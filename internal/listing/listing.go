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
	var all []Entry
	var err error
	switch {
	case t.Section == "":
		all = virtual(res.Sections())
	case t.Source == "":
		if !slices.Contains(res.Sections(), t.Section) {
			return Page{}, ErrNotFound
		}
		all = virtual(res.Sources(t.Section))
	default:
		if all, err = readDir(ctx, res, t, skip); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
				return Page{}, err
			}
			return Page{}, ErrNotFound
		}
		sortEntries(all)
	}

	total := len(all)
	pages := max(1, (total+pageSize-1)/pageSize)
	if page > pages {
		return Page{}, ErrNotFound
	}
	lo := (page - 1) * pageSize
	hi := min(lo+pageSize, total)
	entries := slices.Clone(all[lo:hi])
	return Page{
		Entries: entries,
		Total:   total,
		Page:    page,
		Pages:   pages,
		ETag:    etag(salt, page, pageSize, total, entries),
	}, nil
}

// virtual returns directory entries in the given (config) order.
func virtual(names []string) []Entry {
	out := make([]Entry, len(names))
	for i, n := range names {
		out[i] = Entry{Name: n, Dir: true}
	}
	return out
}

func readDir(ctx context.Context, res *resolve.Resolver, t resolve.Target, skip func(section, source, rel string) bool) ([]Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("listing: %w", err)
	}
	f, err := res.Open(t)
	if err != nil {
		return nil, ErrNotFound
	}
	defer func() { _ = f.Close() }()
	des, err := f.ReadDir(-1)
	if err != nil {
		return nil, ErrNotFound
	}
	root, ok := res.Root(t.Section, t.Source)
	if !ok {
		return nil, ErrNotFound
	}
	out := make([]Entry, 0, len(des))
	for i, de := range des {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("listing: %w", err)
			}
		}
		name := de.Name()
		fi, err := de.Info()
		if err != nil || !res.Eligible(name, fi.Mode()) {
			continue
		}
		if fi.Mode().Type() == fs.ModeSymlink {
			// Eligible only when following; re-check the target through the root.
			fi, err = root.Stat(strings.Join(append(slices.Clone(t.Rel), name), "/"))
			if err != nil || (!fi.Mode().IsRegular() && !fi.IsDir()) {
				continue
			}
		}
		if skip != nil && !fi.IsDir() && skip(t.Section, t.Source, strings.Join(append(slices.Clone(t.Rel), name), "/")) {
			continue
		}
		e := Entry{Name: name, Dir: fi.IsDir(), ModTime: fi.ModTime()}
		if !e.Dir {
			e.Size = fi.Size()
		}
		out = append(out, e)
	}
	return out, nil
}

func sortEntries(es []Entry) {
	slices.SortStableFunc(es, func(a, b Entry) int {
		if a.Dir != b.Dir {
			if a.Dir {
				return -1
			}
			return 1
		}
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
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
