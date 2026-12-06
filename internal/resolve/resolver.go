package resolve

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/saddemu/safeftp/internal/config"
)

// Options controls what the Resolver is willing to serve.
type Options struct {
	// HiddenPatterns are path.Match globs applied to each name below a
	// source root. Matching is case- and Unicode-normalisation-insensitive.
	// Names starting with "." are always hidden.
	HiddenPatterns []string
	// FollowSymlinks allows symlinks that stay inside the source root.
	// When false, a symlink anywhere in the path is ErrNotFound.
	FollowSymlinks bool
}

type section struct {
	sources map[string]*os.Root
	order   []string
}

// Resolver maps validated URL paths onto files below the configured source
// roots. All filesystem access goes through one *os.Root per source, so no
// lookup can leave a source root.
//
// After New returns, a Resolver is read-only and safe for concurrent use.
type Resolver struct {
	sections map[string]*section
	order    []string
	hidden   []string
	folded   []string // hidden, Unicode case-folded and NFC-normalised
	follow   bool
}

// Target is the result of Resolve.
//
// Section "" is the site root; Source "" with a Section set is the section
// index. Neither level has an Info and neither can be opened.
type Target struct {
	Section, Source string
	// Rel holds the decoded segments below the source root; empty for the
	// source root itself.
	Rel           []string
	Dir           bool
	TrailingSlash bool
	// Info comes from Lstat (Stat when following symlinks). It is nil at the
	// site root and section levels.
	Info fs.FileInfo
}

// New opens an *os.Root for every source. Errors name the section and
// source, never the configured path. On error, roots already opened are
// closed.
func New(sections []config.Section, opts Options) (_ *Resolver, err error) {
	folded := make([]string, len(opts.HiddenPatterns))
	for i, p := range opts.HiddenPatterns {
		folded[i] = foldName(p)
		if hasNegatedClass(p) {
			return nil, fmt.Errorf("hidden pattern %d (%q): negated character class is not fold-sound", i+1, p)
		}
		if hasUnescapedQuestion(p) && utf8.RuneCountInString(folded[i]) != utf8.RuneCountInString(p) {
			return nil, fmt.Errorf(`hidden pattern %d (%q): "?" with length-changing case folding is not fold-sound`, i+1, p)
		}
		if _, perr := path.Match(p, ""); perr != nil {
			return nil, fmt.Errorf("hidden pattern %d (%q): invalid glob", i+1, p)
		}
		if _, perr := path.Match(folded[i], ""); perr != nil {
			return nil, fmt.Errorf("hidden pattern %d (%q): invalid glob after case folding", i+1, p)
		}
	}
	r := &Resolver{
		sections: make(map[string]*section, len(sections)),
		hidden:   slices.Clone(opts.HiddenPatterns),
		folded:   folded,
		follow:   opts.FollowSymlinks,
	}
	defer func() {
		if err != nil {
			_ = r.Close()
		}
	}()
	for _, sec := range sections {
		if !validName(sec.Name) {
			return nil, fmt.Errorf("section %q: invalid name", sec.Name)
		}
		if r.Hidden(sec.Name) {
			return nil, fmt.Errorf("section %q: name matches a hidden pattern", sec.Name)
		}
		if _, dup := r.sections[sec.Name]; dup {
			return nil, fmt.Errorf("section %q: duplicate name", sec.Name)
		}
		s := &section{sources: make(map[string]*os.Root, len(sec.Sources))}
		r.sections[sec.Name] = s
		r.order = append(r.order, sec.Name)
		for _, src := range sec.Sources {
			if !validName(src.Name) {
				return nil, fmt.Errorf("source %q in section %q: invalid name", src.Name, sec.Name)
			}
			if r.Hidden(src.Name) {
				return nil, fmt.Errorf("source %q in section %q: name matches a hidden pattern", src.Name, sec.Name)
			}
			if _, dup := s.sources[src.Name]; dup {
				return nil, fmt.Errorf("source %q in section %q: duplicate name", src.Name, sec.Name)
			}
			root, oerr := os.OpenRoot(src.Path)
			if oerr != nil {
				// oerr carries the path; only a fixed class is reported.
				return nil, fmt.Errorf("source %q in section %q: cannot open: %s", src.Name, sec.Name, openErrClass(oerr))
			}
			s.sources[src.Name] = root
			s.order = append(s.order, src.Name)
		}
	}
	return r, nil
}

// hasNegatedClass reports whether p contains "[^" or "[!" outside a
// backslash escape.
func hasNegatedClass(p string) bool {
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '[':
			if i+1 < len(p) && (p[i+1] == '^' || p[i+1] == '!') {
				return true
			}
		}
	}
	return false
}

// hasUnescapedQuestion reports whether p contains a "?" wildcard.
func hasUnescapedQuestion(p string) bool {
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			i++
		case '?':
			return true
		}
	}
	return false
}

// validName reports whether a section or source name can be reached as a
// URL segment. Config validation is stricter; this is a backstop.
func validName(name string) bool {
	return SafeName(name) && !strings.HasPrefix(name, ".")
}

func openErrClass(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, syscall.ENOTDIR):
		return "not a directory"
	default:
		return "open failed"
	}
}

// Close closes every source root. Resolve and Open fail with ErrNotFound
// afterwards.
func (r *Resolver) Close() error {
	var errs []error
	for _, name := range r.order {
		s := r.sections[name]
		for _, src := range s.order {
			if err := s.sources[src].Close(); err != nil {
				errs = append(errs, fmt.Errorf("source %q in section %q: close failed", src, name))
			}
		}
	}
	return errors.Join(errs...)
}

// Sections returns the section names in config order.
func (r *Resolver) Sections() []string {
	return slices.Clone(r.order)
}

// Sources returns the source names of a section in config order, or nil
// for an unknown section.
func (r *Resolver) Sources(sectionName string) []string {
	s, ok := r.sections[sectionName]
	if !ok {
		return nil
	}
	return slices.Clone(s.order)
}

// Root returns the *os.Root of a source, for listing and scanning. Callers
// must keep every access inside it and must never render root.Name().
func (r *Resolver) Root(sectionName, sourceName string) (*os.Root, bool) {
	s, ok := r.sections[sectionName]
	if !ok {
		return nil, false
	}
	root, ok := s.sources[sourceName]
	return root, ok
}

// FollowSymlinks reports whether symlinks inside a source root are served.
func (r *Resolver) FollowSymlinks() bool { return r.follow }

// Hidden reports whether a name below a source root is hidden: it starts
// with "." or matches one of the hidden patterns.
//
// A pattern matches the exact name or, failing that, the case-folded NFC
// form of the name against the case-folded NFC form of the pattern. A
// case-insensitive or normalisation-insensitive filesystem (APFS, CIFS,
// ext4 casefold) would otherwise serve "Thumbs.db" for "THUMBS.DB". This
// errs towards hiding more on case-sensitive filesystems.
func (r *Resolver) Hidden(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	var foldedName string
	for i, p := range r.hidden {
		if ok, _ := path.Match(p, name); ok { // patterns validated in New
			return true
		}
		if foldedName == "" {
			foldedName = foldName(name)
		}
		if ok, _ := path.Match(r.folded[i], foldedName); ok {
			return true
		}
	}
	return false
}

// foldName returns the comparison form used for hidden matching: full
// Unicode case folding (so "ſ" matches "s"), then NFC. A cases.Caser is
// stateful and not safe for concurrent use, so each call builds its own.
//
// An all-ASCII name takes a fast path with the same result: the only ASCII
// case foldings are A-Z to a-z, and ASCII text is already NFC. Listings and
// scans fold every name, so this avoids two transformer allocations per name.
func foldName(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	return norm.NFC.String(cases.Fold().String(s))
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// Eligible reports whether a directory entry may appear in listings,
// search and sums: its name is safe and not hidden, and it is a regular
// file or a directory.
//
// With FollowSymlinks, a symlink is eligible on its name alone. The caller
// (listing, scanner) must then Stat the target through the source Root and
// check again that it is a regular file or a directory. Without
// FollowSymlinks, a symlink is never eligible. Devices, FIFOs, sockets and
// irregular files are never eligible.
func (r *Resolver) Eligible(name string, mode fs.FileMode) bool {
	if !SafeName(name) || r.Hidden(name) {
		return false
	}
	switch {
	case mode.IsRegular(), mode.IsDir():
		return true
	case mode.Type() == fs.ModeSymlink:
		return r.follow
	default:
		return false
	}
}

// Resolve validates a raw escaped URL path (see RequestPath) and stats its
// target below the matching source root. Every failure is ErrNotFound and
// the error text never contains input bytes or filesystem paths.
//
// Hidden and unsafe names are rejected before any filesystem call. A
// device, FIFO or socket is rejected from its Lstat/Stat result, before any
// open. A file requested with a trailing slash is ErrNotFound; a directory
// without one resolves with TrailingSlash false so the caller can redirect.
func (r *Resolver) Resolve(escapedPath string) (Target, error) {
	segs, slash, err := SplitEscaped(escapedPath)
	if err != nil {
		return Target{}, err
	}
	var rel []string
	if len(segs) > 2 {
		rel = segs[2:]
	}
	for _, s := range rel {
		if !SafeName(s) || r.Hidden(s) {
			return Target{}, notFound("hidden or unsafe name")
		}
	}
	if len(segs) == 0 {
		return Target{Dir: true, TrailingSlash: slash}, nil
	}
	sec, ok := r.sections[segs[0]]
	if !ok {
		return Target{}, notFound("unknown section")
	}
	if len(segs) == 1 {
		return Target{Section: segs[0], Dir: true, TrailingSlash: slash}, nil
	}
	root, ok := sec.sources[segs[1]]
	if !ok {
		return Target{}, notFound("unknown source")
	}
	fi, err := r.stat(root, rel)
	if err != nil {
		return Target{}, err
	}
	dir := fi.IsDir()
	if !dir && !fi.Mode().IsRegular() {
		return Target{}, notFound("not a regular file or directory")
	}
	if !dir && slash {
		return Target{}, notFound("trailing slash on a file")
	}
	return Target{
		Section:       segs[0],
		Source:        segs[1],
		Rel:           rel,
		Dir:           dir,
		TrailingSlash: slash,
		Info:          fi,
	}, nil
}

// stat returns the FileInfo of rel below root. Without FollowSymlinks it
// Lstats every prefix, because os.Root itself follows symlinks that stay
// inside the root.
func (r *Resolver) stat(root *os.Root, rel []string) (fs.FileInfo, error) {
	if len(rel) == 0 {
		fi, err := root.Stat(".")
		if err != nil {
			return nil, notFound("source root unavailable")
		}
		return fi, nil
	}
	full := strings.Join(rel, "/")
	if r.follow {
		fi, err := root.Stat(full) // os.Root refuses links that escape
		if err != nil {
			return nil, notFound("stat failed")
		}
		return fi, nil
	}
	var fi fs.FileInfo
	end := -1
	for i, s := range rel {
		end += 1 + len(s) // segments never contain "/", so this is a prefix of full
		var err error
		fi, err = root.Lstat(full[:end])
		if err != nil {
			return nil, notFound("lstat failed")
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, notFound("symlink")
		}
		if i < len(rel)-1 && !fi.IsDir() {
			return nil, notFound("not a directory")
		}
	}
	return fi, nil
}

// Open opens a resolved source-level target read-only with O_NONBLOCK and
// checks with os.SameFile that it is still the inode Resolve saw. Any
// mismatch or failure is ErrNotFound. Site-root and section-level targets
// cannot be opened.
//
// t must come from Resolve on this same Resolver; a Target from another
// Resolver is not meaningful here.
//
// The returned file's Name() and any *fs.PathError from its methods
// contain the host path: callers must never render them.
func (r *Resolver) Open(t Target) (*os.File, error) {
	if t.Info == nil {
		return nil, notFound("nothing to open")
	}
	root, ok := r.Root(t.Section, t.Source)
	if !ok {
		return nil, notFound("unknown source")
	}
	// Target fields are exported; re-check them rather than trusting the caller.
	for _, s := range t.Rel {
		if !SafeName(s) || r.Hidden(s) {
			return nil, notFound("hidden or unsafe name")
		}
	}
	if m := t.Info.Mode(); !m.IsRegular() && !m.IsDir() {
		return nil, notFound("not a regular file or directory")
	}
	name := "."
	if len(t.Rel) > 0 {
		name = strings.Join(t.Rel, "/")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, notFound("open failed")
	}
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, t.Info) || (!fi.Mode().IsRegular() && !fi.IsDir()) {
		_ = f.Close()
		return nil, notFound("file changed between stat and open")
	}
	return f, nil
}
