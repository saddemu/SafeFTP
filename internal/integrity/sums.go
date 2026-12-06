package integrity

import (
	"bytes"
	"context"
	"io/fs"
	"slices"
	"strings"

	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/resolve"
)

// SumsResult is the SHA256SUMS content of one directory.
type SumsResult struct {
	Body []byte
	// Complete is false while any eligible file lacks a cache entry for its
	// current stat tuple; Body then holds only the known lines and must not
	// be served.
	Complete bool
	Missing  int
	// MissingJobs names those files, so a caller can enqueue them.
	MissingJobs []Job
}

// BuildSums renders the GNU-format SHA256SUMS of the files directly inside
// the directory rel of section/source. It lists what the listing would show
// (eligible regular files, symlinks only when the resolver follows them and
// the target is regular), minus files the hasher found unreadable, sorted by
// name bytes. A file counts as hashed only if the cache entry matches its
// current stat tuple (Lookup). Every error wraps resolve.ErrNotFound and
// carries no path. ctx is checked per entry; its error is returned as is.
func BuildSums(ctx context.Context, res *resolve.Resolver, c *Cache, h *Hasher, section, source string, rel []string) (SumsResult, error) {
	root, ok := res.Root(section, source)
	if !ok {
		return SumsResult{}, resolve.ErrNotFound
	}
	for _, s := range rel {
		if !resolve.ValidSegment(s) {
			return SumsResult{}, resolve.ErrNotFound
		}
	}
	dir := "."
	if len(rel) > 0 {
		dir = strings.Join(rel, "/")
	}
	d, err := root.Open(dir)
	if err != nil {
		return SumsResult{}, resolve.ErrNotFound
	}
	defer func() { _ = d.Close() }()
	des, err := d.ReadDir(-1)
	if err != nil {
		return SumsResult{}, resolve.ErrNotFound
	}
	slices.SortFunc(des, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })

	prefix := section + "/" + source + "/"
	if len(rel) > 0 {
		prefix += strings.Join(rel, "/") + "/"
	}
	var body bytes.Buffer
	res0 := SumsResult{Complete: true}
	for _, de := range des {
		if err := ctx.Err(); err != nil {
			return SumsResult{}, err
		}
		name := de.Name()
		fi, err := de.Info()
		if err != nil || !res.Eligible(name, fi.Mode()) {
			continue
		}
		if fi.Mode().Type() == fs.ModeSymlink {
			// Eligible only when following; judge the target through the root.
			if fi, err = root.Stat(strings.TrimPrefix(dir+"/"+name, "./")); err != nil {
				continue
			}
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		key := prefix + name
		if h != nil && h.Unreadable(key) {
			continue
		}
		e, ok := c.Lookup(key, fsid.Of(fi))
		if !ok {
			res0.Complete = false
			res0.Missing++
			res0.MissingJobs = append(res0.MissingJobs, Job{Section: section, Source: source, Rel: strings.TrimPrefix(prefix+name, section+"/"+source+"/")})
			continue
		}
		body.WriteString(sumsLine(e, name))
	}
	res0.Body = body.Bytes()
	return res0, nil
}

var sumsEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`)

// sumsLine formats one GNU coreutils line. A name containing a backslash,
// LF or CR gets a leading backslash and the escaped name, so that
// sha256sum -c reads it back. resolve.SafeName already rejects such names;
// this keeps the output correct if that ever changes.
func sumsLine(hexSum, name string) string {
	if strings.ContainsAny(name, "\\\n\r") {
		return `\` + hexSum + "  " + sumsEscaper.Replace(name) + "\n"
	}
	return hexSum + "  " + name + "\n"
}
