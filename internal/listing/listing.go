// Package listing builds filtered, sorted, paginated directory views. It
// shows only what the resolver would serve.
package listing

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/saddemu/safeftp/internal/resolve"
)

// Entry is one visible directory entry.
type Entry struct {
	Name    string // on-disk name, unmodified
	Dir     bool
	Size    int64 // 0 for dirs
	ModTime time.Time
}

// Page is one page of a directory listing.
type Page struct {
	Entries []Entry // dirs first, then files; each group sorted case-insensitively
	Total   int     // eligible entries in the directory
	Page    int     // 1-based
	Pages   int     // at least 1
	ETag    string  // weak entity tag over this page's content
}

// ErrNotFound is returned for every failure other than a done context; it
// never carries paths.
var ErrNotFound = resolve.ErrNotFound

// List returns page (1-based) of the directory t, which must come from
// res.Resolve. The site root lists sections and a section lists its sources,
// both as directories with a zero ModTime. Any other target is read from disk.
//
// skip, when not nil, is asked about every file (never a directory) with
// its section, source and slash path below the source; files it reports true
// for (unreadable ones) are dropped, so the ETag changes with them.
//
// salt is mixed into the ETag; the caller puts everything that changes the
// rendering into it. ctx is checked before the directory is opened and then every 64
// entries; its error is returned wrapped, never as ErrNotFound.
func List(ctx context.Context, res *resolve.Resolver, t resolve.Target, page, pageSize int, salt string, skip func(section, source, rel string) bool) (Page, error) {
	if page < 1 || pageSize < 1 || !t.Dir {
		return Page{}, ErrNotFound
	}
	var (
		entries []Entry
		total   int
	)
	switch {
	case t.Section == "":
		entries, total = pageOf(virtual(res.Sections()), page, pageSize)
	case t.Source == "":
		if !slices.Contains(res.Sections(), t.Section) {
			return Page{}, ErrNotFound
		}
		entries, total = pageOf(virtual(res.Sources(t.Section)), page, pageSize)
	default:
		var err error
		if entries, total, err = readDir(ctx, res, t, page, pageSize, skip); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
				return Page{}, err
			}
			return Page{}, ErrNotFound
		}
	}
	pages := max(1, (total+pageSize-1)/pageSize)
	if page > pages {
		return Page{}, ErrNotFound
	}
	return Page{
		Entries: entries,
		Total:   total,
		Page:    page,
		Pages:   pages,
		ETag:    etag(salt, page, pageSize, total, entries),
	}, nil
}

// pageOf returns page (1-based) of all and the total; nil when page is out
// of range (List then answers ErrNotFound).
func pageOf(all []Entry, page, pageSize int) ([]Entry, int) {
	lo, hi, ok := bounds(len(all), page, pageSize)
	if !ok {
		return nil, len(all)
	}
	return slices.Clone(all[lo:hi]), len(all)
}

// bounds returns the slice bounds of page (1-based) among total entries;
// page 1 of an empty directory is valid and empty.
func bounds(total, page, pageSize int) (lo, hi int, ok bool) {
	if pages := max(1, (total+pageSize-1)/pageSize); page > pages {
		return 0, 0, false
	}
	lo = (page - 1) * pageSize
	return lo, min(lo+pageSize, total), true
}

// virtual returns directory entries in the given (config) order.
func virtual(names []string) []Entry {
	out := make([]Entry, len(names))
	for i, n := range names {
		out[i] = Entry{Name: n, Dir: true}
	}
	return out
}

// readBatch is how many directory entries are read at a time.
const readBatch = 256

// candidate is an eligible directory entry: what the sort and the page
// need, without the DirEntry and FileInfo it came from.
type candidate struct {
	name, key string // key is strings.ToLower(name), computed once for the sort
	mtime     time.Time
	size      int64
	dir       bool
}

// readDir returns page (1-based) of the eligible entries of t and their
// total; nil entries (no error) when page is out of range.
//
// The whole directory has to be read to count and sort it. It is read in
// batches and only a compact record is kept per eligible entry, so the live
// memory of a listing is about 130 bytes per entry instead of a DirEntry
// plus a FileInfo per entry (M-02). Stat'ing only the page's entries would
// not save syscalls: a directory opened through an os.Root has every entry
// lstat'ed by ReadDir itself.
func readDir(ctx context.Context, res *resolve.Resolver, t resolve.Target, page, pageSize int, skip func(section, source, rel string) bool) ([]Entry, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, fmt.Errorf("listing: %w", err)
	}
	f, err := res.Open(t)
	if err != nil {
		return nil, 0, ErrNotFound
	}
	defer func() { _ = f.Close() }()
	root, ok := res.Root(t.Section, t.Source)
	if !ok {
		return nil, 0, ErrNotFound
	}
	prefix := ""
	if len(t.Rel) > 0 {
		prefix = strings.Join(t.Rel, "/") + "/"
	}
	var cands []candidate
	for i := 0; ; {
		des, rerr := f.ReadDir(readBatch)
		for _, de := range des {
			if i%64 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, 0, fmt.Errorf("listing: %w", err)
				}
			}
			i++
			name := de.Name()
			fi, err := de.Info()
			if err != nil || !res.Eligible(name, fi.Mode()) {
				continue
			}
			if fi.Mode().Type() == fs.ModeSymlink {
				// Eligible only when following; re-check the target through the root.
				fi, err = root.Stat(prefix + name)
				if err != nil || (!fi.Mode().IsRegular() && !fi.IsDir()) {
					continue
				}
			}
			if skip != nil && !fi.IsDir() && skip(t.Section, t.Source, prefix+name) {
				continue
			}
			c := candidate{name: name, key: strings.ToLower(name), mtime: fi.ModTime(), dir: fi.IsDir()}
			if !c.dir {
				c.size = fi.Size()
			}
			cands = append(cands, c)
		}
		if errors.Is(rerr, io.EOF) || (rerr == nil && len(des) == 0) {
			break
		}
		if rerr != nil {
			return nil, 0, ErrNotFound
		}
	}
	slices.SortStableFunc(cands, func(a, b candidate) int {
		if a.dir != b.dir {
			if a.dir {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.key, b.key); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	lo, hi, ok := bounds(len(cands), page, pageSize)
	if !ok {
		return nil, len(cands), nil // List answers ErrNotFound
	}
	out := make([]Entry, 0, hi-lo)
	for _, c := range cands[lo:hi] {
		out = append(out, Entry{Name: c.name, Dir: c.dir, Size: c.size, ModTime: c.mtime})
	}
	return out, len(cands), nil
}

// etag hashes a length-prefixed binary encoding, so no name can imitate a
// field boundary.
func etag(salt string, page, pageSize, total int, entries []Entry) string {
	h := sha256.New()
	u := func(v int64) { _ = binary.Write(h, binary.BigEndian, v) }
	s := func(v string) {
		u(int64(len(v)))
		_, _ = h.Write([]byte(v))
	}
	s(salt)
	u(int64(page))
	u(int64(pageSize))
	u(int64(total))
	u(int64(len(entries)))
	for _, e := range entries {
		s(e.Name)
		if e.Dir {
			u(1)
		} else {
			u(0)
		}
		u(e.Size)
		// The zero time (virtual levels) has no meaningful UnixNano.
		if e.ModTime.IsZero() {
			u(0)
		} else {
			u(e.ModTime.UnixNano())
		}
	}
	sum := h.Sum(nil)
	return `W/"` + base64.RawURLEncoding.EncodeToString(sum)[:22] + `"`
}
