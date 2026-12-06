package resolve

import (
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/saddemu/safeftp/internal/config"
)

const sentinel = "SAFEFTP-SENTINEL-OUTSIDE"

// nfdName is "café.iso" in NFD form, built from code points so editors and
// formatters cannot silently normalise it.
var nfdName = nfdCafe + ".iso"

var fixtureHidden = []string{".*", "*.part", "Thumbs.db"}

type fixture struct {
	dir      string // t.TempDir()
	src      string // dir/root/iso, the source root of iso/linux
	outside  string // dir/outside
	sections []config.Section
}

// newFixture builds the test tree described in the Task 7 brief.
func newFixture(tb testing.TB) fixture {
	tb.Helper()
	dir := tb.TempDir()
	fx := fixture{
		dir:     dir,
		src:     filepath.Join(dir, "root", "iso"),
		outside: filepath.Join(dir, "outside"),
	}
	mkdir := func(p string) {
		tb.Helper()
		if err := os.MkdirAll(p, 0o750); err != nil {
			tb.Fatal(err)
		}
	}
	write := func(p, content string) {
		tb.Helper()
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	link := func(target, p string) {
		tb.Helper()
		if err := os.Symlink(target, p); err != nil {
			tb.Fatal(err)
		}
	}
	mkdir(fx.outside)
	write(filepath.Join(fx.outside, "secret.txt"), sentinel)
	mkdir(filepath.Join(fx.src, "sub"))
	for _, name := range []string{"a.iso", ".hidden", "x.part", "Thumbs.db", nfdName, "a+b c.iso", "bad\nname"} {
		write(filepath.Join(fx.src, name), "file:"+name)
	}
	write(filepath.Join(fx.src, "sub", "b.iso"), "file:sub/b.iso")
	link("a.iso", filepath.Join(fx.src, "link-in"))
	link("sub", filepath.Join(fx.src, "dirlink"))
	link("../../outside/secret.txt", filepath.Join(fx.src, "link-out"))
	link(fx.outside, filepath.Join(fx.src, "abs-out"))
	fx.sections = []config.Section{{
		Name:    "iso",
		Sources: []config.Source{{Name: "linux", Path: fx.src}},
	}}
	return fx
}

func (fx fixture) resolver(tb testing.TB, follow bool) *Resolver {
	tb.Helper()
	r, err := New(fx.sections, Options{HiddenPatterns: fixtureHidden, FollowSymlinks: follow})
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	tb.Cleanup(func() {
		if err := r.Close(); err != nil {
			tb.Errorf("Close: %v", err)
		}
	})
	return r
}

type treeCase struct {
	path       string
	wantErr    bool
	followOnly bool // ErrNotFound when follow=false, ok when follow=true
	wantDir    bool
	wantSlash  bool
	section    string
	source     string
	rel        []string
}

// treeCases is shared by TestResolveTree and the FuzzResolve seed corpus.
var treeCases = []treeCase{
	{path: "/", wantDir: true, wantSlash: true},
	{path: "/iso/", wantDir: true, wantSlash: true, section: "iso"},
	{path: "/iso", wantDir: true, section: "iso"},
	{path: "/iso/linux/", wantDir: true, wantSlash: true, section: "iso", source: "linux"},
	{path: "/iso/linux", wantDir: true, section: "iso", source: "linux"},
	{path: "/iso/linux/a.iso", section: "iso", source: "linux", rel: []string{"a.iso"}},
	{path: "/iso/linux/a.iso/", wantErr: true},
	{path: "/iso/linux/a.iso/x", wantErr: true},
	{path: "/iso/linux/sub/b.iso", section: "iso", source: "linux", rel: []string{"sub", "b.iso"}},
	{path: "/iso/linux/sub/b.iso/", wantErr: true},
	{path: "/iso/linux/sub/", wantDir: true, wantSlash: true, section: "iso", source: "linux", rel: []string{"sub"}},
	{path: "/iso/linux/sub", wantDir: true, section: "iso", source: "linux", rel: []string{"sub"}},
	{path: "/nope/", wantErr: true},
	{path: "/nope", wantErr: true},
	{path: "/ISO/", wantErr: true},
	{path: "/iso/nope/", wantErr: true},
	{path: "/iso/linux/nope", wantErr: true},
	{path: "/iso/linux/sub/nope", wantErr: true},
	{path: "/iso/linux/.hidden", wantErr: true},
	{path: "/iso/linux/.hidden/", wantErr: true},
	{path: "/iso/linux/x.part", wantErr: true},
	{path: "/iso/linux/Thumbs.db", wantErr: true},
	// Hidden matching is case- and normalisation-insensitive, so that a
	// case-insensitive filesystem (APFS, CIFS, ext4 casefold) cannot serve a
	// hidden file under another spelling.
	{path: "/iso/linux/X.PART", wantErr: true},
	{path: "/iso/linux/x.PART", wantErr: true},
	{path: "/iso/linux/THUMBS.DB", wantErr: true},
	{path: "/iso/linux/thumbs.db", wantErr: true},
	{path: "/iso/linux/.git/config", wantErr: true},
	{path: "/iso/linux/link-in", followOnly: true, section: "iso", source: "linux", rel: []string{"link-in"}},
	{path: "/iso/linux/link-in/", wantErr: true},
	{path: "/iso/linux/dirlink/b.iso", followOnly: true, section: "iso", source: "linux", rel: []string{"dirlink", "b.iso"}},
	{path: "/iso/linux/dirlink/", followOnly: true, wantDir: true, wantSlash: true, section: "iso", source: "linux", rel: []string{"dirlink"}},
	{path: "/iso/linux/dirlink", followOnly: true, wantDir: true, section: "iso", source: "linux", rel: []string{"dirlink"}},
	{path: "/iso/linux/link-out", wantErr: true},
	{path: "/iso/linux/abs-out/secret.txt", wantErr: true},
	{path: "/iso/linux/abs-out/", wantErr: true},
	{path: "/iso/linux/abs-out", wantErr: true},
	{path: "/iso/linux/bad%0Aname", wantErr: true},
	{path: "/iso/linux/sub/../a.iso", wantErr: true},
	{path: "/iso/linux/%2e%2e/%2e%2e/outside/secret.txt", wantErr: true},
	{path: "/iso/linux/..%2F..%2Foutside/secret.txt", wantErr: true},
	{path: "/iso/linux/a+b%20c.iso", section: "iso", source: "linux", rel: []string{"a+b c.iso"}},
}

func TestResolveTree(t *testing.T) {
	fx := newFixture(t)
	for _, follow := range []bool{false, true} {
		r := fx.resolver(t, follow)
		name := "nofollow"
		if follow {
			name = "follow"
		}
		t.Run(name, func(t *testing.T) {
			rows := 0
			for _, tc := range treeCases {
				rows++
				t.Run(tc.path, func(t *testing.T) {
					got, err := r.Resolve(tc.path)
					wantErr := tc.wantErr || (tc.followOnly && !follow)
					if wantErr {
						if !errors.Is(err, ErrNotFound) {
							t.Fatalf("Resolve(%q) = %+v, %v; want ErrNotFound", tc.path, got, err)
						}
						if !reflect.DeepEqual(got, Target{}) {
							t.Errorf("Resolve(%q) returned non-zero target on error: %+v", tc.path, got)
						}
						assertCleanErr(t, fx, err)
						return
					}
					if err != nil {
						t.Fatalf("Resolve(%q): unexpected error %v", tc.path, err)
					}
					if got.Dir != tc.wantDir || got.TrailingSlash != tc.wantSlash {
						t.Errorf("Resolve(%q) Dir=%v Slash=%v, want Dir=%v Slash=%v", tc.path, got.Dir, got.TrailingSlash, tc.wantDir, tc.wantSlash)
					}
					if got.Section != tc.section || got.Source != tc.source {
						t.Errorf("Resolve(%q) section/source = %q/%q, want %q/%q", tc.path, got.Section, got.Source, tc.section, tc.source)
					}
					if len(got.Rel) != 0 || len(tc.rel) != 0 {
						if !reflect.DeepEqual(got.Rel, tc.rel) {
							t.Errorf("Resolve(%q) Rel = %q, want %q", tc.path, got.Rel, tc.rel)
						}
					}
					if tc.source == "" {
						if got.Info != nil {
							t.Errorf("Resolve(%q) Info = %v, want nil at root/section level", tc.path, got.Info)
						}
						return
					}
					if got.Info == nil {
						t.Fatalf("Resolve(%q) Info is nil", tc.path)
					}
					if got.Info.IsDir() != tc.wantDir || (!tc.wantDir && !got.Info.Mode().IsRegular()) {
						t.Errorf("Resolve(%q) Info mode = %v, wantDir %v", tc.path, got.Info.Mode(), tc.wantDir)
					}
				})
			}
			t.Logf("%s: %d tree rows", name, rows)
		})
	}
}

// assertCleanErr checks that an error carries no path or fixture text.
func assertCleanErr(t *testing.T, fx fixture, err error) {
	t.Helper()
	msg := err.Error()
	if strings.Contains(msg, fx.dir) || strings.ContainsAny(msg, `/\`) || strings.Contains(msg, sentinel) {
		t.Errorf("error text leaks a path or data: %q", msg)
	}
	if !strings.HasPrefix(msg, ErrNotFound.Error()) {
		t.Errorf("error text %q does not start with %q", msg, ErrNotFound.Error())
	}
}

func TestResolveNFDName(t *testing.T) {
	fx := newFixture(t)
	for _, follow := range []bool{false, true} {
		r := fx.resolver(t, follow)
		got, err := r.Resolve("/iso/linux/" + url.PathEscape(nfdName))
		if err != nil {
			t.Fatalf("follow=%v: %v", follow, err)
		}
		if got.Dir || got.Info == nil || !got.Info.Mode().IsRegular() {
			t.Fatalf("follow=%v: not a file: %+v", follow, got)
		}
		if !reflect.DeepEqual(got.Rel, []string{nfdName}) {
			t.Fatalf("Rel = %q, want NFD bytes kept", got.Rel)
		}
	}
}

func TestResolveLiteralPlus(t *testing.T) {
	fx := newFixture(t)
	r := fx.resolver(t, false)
	got, err := r.Resolve("/iso/linux/a+b%20c.iso")
	if err != nil {
		t.Fatal(err)
	}
	if got.Dir || got.Info == nil || !got.Info.Mode().IsRegular() {
		t.Fatalf("not a file: %+v", got)
	}
	// A literal '+' is not a space in a path.
	if _, err := r.Resolve("/iso/linux/a%20b%20c.iso"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("'+' decoded as space: %v", err)
	}
}

func TestResolveHiddenPatternInMiddle(t *testing.T) {
	fx := newFixture(t)
	if err := os.MkdirAll(filepath.Join(fx.src, "build.part"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fx.src, "build.part", "c.iso"), []byte("c"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, follow := range []bool{false, true} {
		r := fx.resolver(t, follow)
		for _, p := range []string{"/iso/linux/build.part/", "/iso/linux/build.part/c.iso"} {
			if _, err := r.Resolve(p); !errors.Is(err, ErrNotFound) {
				t.Errorf("follow=%v Resolve(%q) = %v, want ErrNotFound", follow, p, err)
			}
		}
	}
}

func TestResolveFollowIntoHidden(t *testing.T) {
	// A visible link whose target is hidden: with following enabled, the
	// link is the operator's choice; with following disabled it is refused.
	fx := newFixture(t)
	if err := os.Symlink(".hidden", filepath.Join(fx.src, "to-hidden")); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.resolver(t, false).Resolve("/iso/linux/to-hidden"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("follow=false: %v", err)
	}
	if _, err := fx.resolver(t, true).Resolve("/iso/linux/to-hidden"); err != nil {
		t.Fatalf("follow=true: %v", err)
	}
}

func TestResolveSplitError(t *testing.T) {
	fx := newFixture(t)
	r := fx.resolver(t, false)
	for _, p := range []string{"", "iso", "//iso", "/iso/linux/%zz", "/iso/linux/%00"} {
		if _, err := r.Resolve(p); !errors.Is(err, ErrNotFound) {
			t.Errorf("Resolve(%q) = %v, want ErrNotFound", p, err)
		}
	}
}

func TestResolveConcurrent(t *testing.T) {
	fx := newFixture(t)
	for _, follow := range []bool{false, true} {
		r := fx.resolver(t, follow)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 20 {
					for _, tc := range treeCases {
						tgt, err := r.Resolve(tc.path)
						wantErr := tc.wantErr || (tc.followOnly && !follow)
						if (err != nil) != wantErr {
							t.Errorf("Resolve(%q) follow=%v: err = %v, wantErr %v", tc.path, follow, err, wantErr)
							continue
						}
						if err != nil {
							continue
						}
						if tgt.Source == "" {
							continue
						}
						f, err := r.Open(tgt)
						if err != nil {
							t.Errorf("Open(%q): %v", tc.path, err)
							continue
						}
						_ = f.Close()
					}
				}
			})
		}
		wg.Wait()
	}
}

func TestOpen(t *testing.T) {
	fx := newFixture(t)
	r := fx.resolver(t, false)

	t.Run("file", func(t *testing.T) {
		tgt, err := r.Resolve("/iso/linux/a.iso")
		if err != nil {
			t.Fatal(err)
		}
		f, err := r.Open(tgt)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		b, err := io.ReadAll(f)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != "file:a.iso" {
			t.Fatalf("content = %q", b)
		}
	})

	t.Run("dir", func(t *testing.T) {
		for _, p := range []string{"/iso/linux/sub/", "/iso/linux/"} {
			tgt, err := r.Resolve(p)
			if err != nil {
				t.Fatal(err)
			}
			f, err := r.Open(tgt)
			if err != nil {
				t.Fatalf("Open(%q): %v", p, err)
			}
			ents, err := f.ReadDir(-1)
			_ = f.Close()
			if err != nil || len(ents) == 0 {
				t.Fatalf("ReadDir(%q) = %d entries, %v", p, len(ents), err)
			}
		}
	})

	t.Run("root and section levels", func(t *testing.T) {
		for _, p := range []string{"/", "/iso/", "/iso"} {
			tgt, err := r.Resolve(p)
			if err != nil {
				t.Fatal(err)
			}
			f, err := r.Open(tgt)
			if !errors.Is(err, ErrNotFound) || f != nil {
				t.Fatalf("Open(%q) = %v, %v; want ErrNotFound", p, f, err)
			}
			assertCleanErr(t, fx, err)
		}
	})

	t.Run("forged targets", func(t *testing.T) {
		good, err := r.Resolve("/iso/linux/a.iso")
		if err != nil {
			t.Fatal(err)
		}
		forged := map[string]Target{
			"zero":           {},
			"unknown source": {Section: "iso", Source: "nope", Rel: []string{"a.iso"}, Info: good.Info},
			"unknown sect":   {Section: "nope", Source: "linux", Rel: []string{"a.iso"}, Info: good.Info},
			"nil info":       {Section: "iso", Source: "linux", Rel: []string{"a.iso"}},
			"dotdot":         {Section: "iso", Source: "linux", Rel: []string{"..", "..", "outside", "secret.txt"}, Info: good.Info},
			"slash in seg":   {Section: "iso", Source: "linux", Rel: []string{"sub/b.iso"}, Info: good.Info},
			"hidden":         {Section: "iso", Source: "linux", Rel: []string{".hidden"}, Info: good.Info},
			"other inode":    {Section: "iso", Source: "linux", Rel: []string{"sub", "b.iso"}, Info: good.Info},
			"link out":       {Section: "iso", Source: "linux", Rel: []string{"link-out"}, Info: good.Info},
			"empty seg":      {Section: "iso", Source: "linux", Rel: []string{""}, Info: good.Info},
		}
		// Forged targets whose Info matches the named inode: only the
		// re-check of the segments in Open stops them.
		for _, n := range []string{".hidden", "x.part", "bad\nname"} {
			fi, err := os.Lstat(filepath.Join(fx.src, n))
			if err != nil {
				t.Fatal(err)
			}
			forged["real info "+n] = Target{Section: "iso", Source: "linux", Rel: []string{n}, Info: fi}
		}
		for name, tgt := range forged {
			f, err := r.Open(tgt)
			if !errors.Is(err, ErrNotFound) || f != nil {
				t.Errorf("%s: Open = %v, %v; want ErrNotFound", name, f, err)
				if f != nil {
					_ = f.Close()
				}
				continue
			}
			assertCleanErr(t, fx, err)
		}
	})

	t.Run("swap", func(t *testing.T) {
		fx := newFixture(t)
		r := fx.resolver(t, false)
		other := filepath.Join(fx.src, "other.iso")
		if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
			t.Fatal(err)
		}
		tgt, err := r.Resolve("/iso/linux/a.iso")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(other, filepath.Join(fx.src, "a.iso")); err != nil {
			t.Fatal(err)
		}
		f, err := r.Open(tgt)
		if !errors.Is(err, ErrNotFound) || f != nil {
			t.Fatalf("Open after swap = %v, %v; want ErrNotFound", f, err)
		}
		assertCleanErr(t, fx, err)
	})

	t.Run("swap file for symlink", func(t *testing.T) {
		fx := newFixture(t)
		r := fx.resolver(t, false)
		tgt, err := r.Resolve("/iso/linux/a.iso")
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(fx.src, "a.iso")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../outside/secret.txt", p); err != nil {
			t.Fatal(err)
		}
		f, err := r.Open(tgt)
		if !errors.Is(err, ErrNotFound) || f != nil {
			t.Fatalf("Open after symlink swap = %v, %v; want ErrNotFound", f, err)
		}
	})

	t.Run("deleted", func(t *testing.T) {
		fx := newFixture(t)
		r := fx.resolver(t, false)
		tgt, err := r.Resolve("/iso/linux/a.iso")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(fx.src, "a.iso")); err != nil {
			t.Fatal(err)
		}
		if f, err := r.Open(tgt); !errors.Is(err, ErrNotFound) || f != nil {
			t.Fatalf("Open after delete = %v, %v; want ErrNotFound", f, err)
		}
	})

	t.Run("follow link-in", func(t *testing.T) {
		r := fx.resolver(t, true)
		tgt, err := r.Resolve("/iso/linux/link-in")
		if err != nil {
			t.Fatal(err)
		}
		f, err := r.Open(tgt)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		b, _ := io.ReadAll(f)
		if string(b) != "file:a.iso" {
			t.Fatalf("content = %q", b)
		}
	})
}

func TestEligible(t *testing.T) {
	fx := newFixture(t)
	type want struct{ nofollow, follow bool }
	expect := map[string]want{
		"a.iso":     {true, true},
		"sub":       {true, true},
		".hidden":   {false, false},
		"x.part":    {false, false},
		"Thumbs.db": {false, false},
		"link-in":   {false, true},
		"dirlink":   {false, true},
		"link-out":  {false, true}, // name only; the caller re-checks the target through the Root
		"abs-out":   {false, true},
		nfdName:     {true, true},
		"a+b c.iso": {true, true},
		"bad\nname": {false, false},
	}
	ents, err := os.ReadDir(fx.src)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != len(expect) {
		t.Fatalf("fixture has %d entries, expectations cover %d", len(ents), len(expect))
	}
	rs := map[bool]*Resolver{false: fx.resolver(t, false), true: fx.resolver(t, true)}
	for _, e := range ents {
		w, ok := expect[e.Name()]
		if !ok {
			t.Fatalf("no expectation for %q", e.Name())
		}
		fi, err := os.Lstat(filepath.Join(fx.src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if got := rs[false].Eligible(e.Name(), fi.Mode()); got != w.nofollow {
			t.Errorf("follow=false Eligible(%q, %v) = %v, want %v", e.Name(), fi.Mode(), got, w.nofollow)
		}
		if got := rs[true].Eligible(e.Name(), fi.Mode()); got != w.follow {
			t.Errorf("follow=true Eligible(%q, %v) = %v, want %v", e.Name(), fi.Mode(), got, w.follow)
		}
	}
	special := []fs.FileMode{
		fs.ModeNamedPipe,
		fs.ModeSocket,
		fs.ModeDevice,
		fs.ModeDevice | fs.ModeCharDevice,
		fs.ModeIrregular,
	}
	for _, r := range rs {
		for _, m := range special {
			if r.Eligible("ok.iso", m) {
				t.Errorf("Eligible(ok.iso, %v) = true", m)
			}
		}
		if r.Eligible("..", fs.ModeDir) || r.Eligible("a\\b", 0) {
			t.Error("unsafe name eligible")
		}
	}
}

func TestHidden(t *testing.T) {
	fx := newFixture(t)
	r := fx.resolver(t, false)
	for name, want := range map[string]bool{
		".x": true, ".hidden": true, "x.part": true, "Thumbs.db": true,
		"thumbs.db": true, "THUMBS.DB": true, "X.PART": true, "x.Part": true,
		"Thumb" + string(rune(0x17f)) + ".db": true,  // long s folds to s (ext4 casefold)
		"x.par" + string(rune(0x2c64)) + "t":  false, // unrelated letter stays unrelated
		"a.iso":                               false, "part": false, "a.part.iso": false,
	} {
		if got := r.Hidden(name); got != want {
			t.Errorf("Hidden(%q) = %v, want %v", name, got, want)
		}
	}
	// NFC pattern vs NFD name, and the reverse.
	for _, pc := range []struct{ pattern, name string }{
		{nfcCafe + "*", nfdCafe + ".iso"},
		{nfdCafe + "*", nfcCafe + ".iso"},
		{nfcCafe + "*", "CAF" + string(rune(0xc9)) + ".ISO"}, // upper-case NFC É
		{"[A-Z]*.TMP", "x.tmp"},
	} {
		rp, err := New(fx.sections, Options{HiddenPatterns: []string{pc.pattern}})
		if err != nil {
			t.Fatal(err)
		}
		if !rp.Hidden(pc.name) {
			t.Errorf("pattern %q does not hide %q", pc.pattern, pc.name)
		}
		if rp.Eligible(pc.name, 0) {
			t.Errorf("pattern %q: %q still eligible", pc.pattern, pc.name)
		}
		if rp.Hidden("other.iso") {
			t.Errorf("pattern %q hides other.iso", pc.pattern)
		}
		_ = rp.Close()
	}
	// Dotfiles are hidden even without patterns.
	r2, err := New(fx.sections, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r2.Close() }()
	if !r2.Hidden(".env") || r2.Hidden("x.part") {
		t.Error("default hidden rules wrong")
	}
}

func TestSectionsSourcesRoot(t *testing.T) {
	dir := t.TempDir()
	mk := func(n string) string {
		p := filepath.Join(dir, n)
		if err := os.Mkdir(p, 0o750); err != nil {
			t.Fatal(err)
		}
		return p
	}
	secs := []config.Section{
		{Name: "zeta", Sources: []config.Source{{Name: "b", Path: mk("1")}, {Name: "a", Path: mk("2")}}},
		{Name: "alpha", Sources: []config.Source{{Name: "x", Path: mk("3")}}},
	}
	r, err := New(secs, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if got := r.Sections(); !reflect.DeepEqual(got, []string{"zeta", "alpha"}) {
		t.Errorf("Sections = %q", got)
	}
	if got := r.Sources("zeta"); !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Errorf("Sources(zeta) = %q", got)
	}
	if got := r.Sources("nope"); got != nil {
		t.Errorf("Sources(nope) = %q", got)
	}
	// Returned slices are copies.
	r.Sections()[0] = "mutated"
	r.Sources("zeta")[0] = "mutated"
	if r.Sections()[0] != "zeta" || r.Sources("zeta")[0] != "b" {
		t.Error("Sections/Sources expose internal slices")
	}
	if root, ok := r.Root("zeta", "a"); !ok || root == nil {
		t.Error("Root(zeta, a) missing")
	}
	for _, k := range [][2]string{{"zeta", "x"}, {"nope", "a"}, {"", ""}} {
		if root, ok := r.Root(k[0], k[1]); ok || root != nil {
			t.Errorf("Root(%q, %q) found", k[0], k[1])
		}
	}
}

func TestNewErrors(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.Mkdir(good, 0o750); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "does-not-exist")

	cases := map[string]struct {
		secs     []config.Section
		hidden   []string
		contains string
	}{
		"missing source": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: missing}}}},
			contains: `source "linux"`,
		},
		"source is a file": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: file}}}},
			contains: `source "linux"`,
		},
		"second source fails": {
			secs: []config.Section{
				{Name: "iso", Sources: []config.Source{{Name: "ok", Path: good}}},
				{Name: "img", Sources: []config.Source{{Name: "bad", Path: missing}}},
			},
			contains: `source "bad" in section "img"`,
		},
		"bad hidden pattern": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: good}}}},
			hidden:   []string{"*.part", "["},
			contains: "hidden pattern",
		},
		"duplicate section": {
			secs: []config.Section{
				{Name: "iso", Sources: []config.Source{{Name: "a", Path: good}}},
				{Name: "iso", Sources: []config.Source{{Name: "b", Path: good}}},
			},
			contains: `section "iso"`,
		},
		"duplicate source": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "a", Path: good}, {Name: "a", Path: good}}}},
			contains: `source "a"`,
		},
		"invalid section name": {
			secs:     []config.Section{{Name: "..", Sources: []config.Source{{Name: "a", Path: good}}}},
			contains: "section",
		},
		"negated class caret": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: good}}}},
			hidden:   []string{"[^a-z]*"},
			contains: "negated character class",
		},
		"escaped backslash then negated class": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: good}}}},
			hidden:   []string{`\\[^x]`},
			contains: "negated character class",
		},
		"negated class bang": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: good}}}},
			hidden:   []string{"[!x]"},
			contains: "negated character class",
		},
		"question mark with length-changing fold": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: good}}}},
			hidden:   []string{"straße?"},
			contains: `"?" with length-changing case folding`,
		},
		"hidden section name": {
			secs:     []config.Section{{Name: "private", Sources: []config.Source{{Name: "a", Path: good}}}},
			hidden:   []string{"priv*"},
			contains: `section "private": name matches a hidden pattern`,
		},
		"hidden source name by pattern": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: "Secret", Path: good}}}},
			hidden:   []string{"secret"},
			contains: `source "Secret" in section "iso": name matches a hidden pattern`,
		},
		"hidden source name": {
			secs:     []config.Section{{Name: "iso", Sources: []config.Source{{Name: ".a", Path: good}}}},
			contains: "source",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := New(tc.secs, Options{HiddenPatterns: tc.hidden})
			if err == nil {
				_ = r.Close()
				t.Fatal("New succeeded")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.contains) {
				t.Errorf("error %q does not contain %q", msg, tc.contains)
			}
			if strings.Contains(msg, dir) || strings.Contains(msg, "does-not-exist") {
				t.Errorf("error leaks a path: %q", msg)
			}
		})
	}
}

func TestResolveAfterClose(t *testing.T) {
	fx := newFixture(t)
	r, err := New(fx.sections, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	// After Close the roots are unusable; Resolve must still fail closed.
	if _, err := r.Resolve("/iso/linux/a.iso"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve after Close = %v", err)
	}
}

func TestNewAcceptsFoldSoundPatterns(t *testing.T) {
	good := t.TempDir()
	secs := []config.Section{{Name: "iso", Sources: []config.Source{{Name: "linux", Path: good}}}}
	for _, p := range []string{"stra?e", "?.db", "straße*", `\[^x]`, "[a-c]x*", `[\^]`} {
		r, err := New(secs, Options{HiddenPatterns: []string{p}})
		if err != nil {
			t.Errorf("pattern %q: %v", p, err)
			continue
		}
		_ = r.Close()
	}
}

// TestFoldNameASCIIFastPath: the ASCII fast path gives exactly the full
// fold + NFC result, for every ASCII string of length 1 and 2 and for
// longer mixed strings; non-ASCII names still take the full path.
func TestFoldNameASCIIFastPath(t *testing.T) {
	full := func(s string) string { return norm.NFC.String(cases.Fold().String(s)) }
	for a := range 128 {
		if s := string(rune(a)); foldName(s) != full(s) {
			t.Fatalf("foldName(%q) = %q, want %q", s, foldName(s), full(s))
		}
		for b := range 128 {
			if s := string([]byte{byte(a), byte(b)}); foldName(s) != full(s) {
				t.Fatalf("foldName(%q) = %q, want %q", s, foldName(s), full(s))
			}
		}
	}
	for _, s := range []string{"Thumbs.DB", "README.md", "Release-00001.ISO", "a b~c", "ſ", "KELVIN K", "Straße", "é", "ÀB"} {
		if foldName(s) != full(s) {
			t.Errorf("foldName(%q) = %q, want %q", s, foldName(s), full(s))
		}
	}
}
