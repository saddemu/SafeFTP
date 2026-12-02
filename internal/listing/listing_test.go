package listing

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
)

type fixture struct {
	src string
	res *resolve.Resolver
}

func newFixture(t *testing.T, follow bool) fixture {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "root", "iso")
	outside := filepath.Join(dir, "outside")
	for _, d := range []string{src, outside, filepath.Join(dir, "root", "other")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"Beta", "alpha", "Gamma"} {
		if err := os.Mkdir(filepath.Join(src, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"b.txt": "bb", "A.txt": "a", "c.txt": "cccc", "Zed.bin": "zzzzzz", "e.txt": "",
		".hid": "h", "x.part": "p", "bad\nname": "n",
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(src, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "A.txt"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	for l, target := range map[string]string{
		"lnk-in":   "A.txt",
		"lnk-dir":  "alpha",
		"lnk-out":  "../../outside/secret",
		"lnk-dang": "nowhere",
		"lnk-fifo": "fifo",
	} {
		if err := os.Symlink(target, filepath.Join(src, l)); err != nil {
			t.Fatal(err)
		}
	}
	mkfifo(t, filepath.Join(src, "fifo"))
	res, err := resolve.New([]config.Section{
		{Name: "iso", Sources: []config.Source{{Name: "linux", Path: src}, {Name: "other", Path: filepath.Join(dir, "root", "other")}}},
		{Name: "docs"},
	}, resolve.Options{HiddenPatterns: []string{".*", "*.part"}, FollowSymlinks: follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Close() })
	return fixture{src: src, res: res}
}

func (f fixture) target(t *testing.T, p string) resolve.Target {
	t.Helper()
	tg, err := f.res.Resolve(p)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func names(es []Entry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Name
	}
	return out
}

func eq(a, b []string) bool { return slices.Equal(a, b) }

func TestListDirectory(t *testing.T) {
	for _, follow := range []bool{false, true} {
		f := newFixture(t, follow)
		p, err := List(context.Background(), f.res, f.target(t, "/iso/linux/"), 1, 100, "v1", nil)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"alpha", "Beta", "Gamma", "A.txt", "b.txt", "c.txt", "e.txt", "Zed.bin"}
		if follow {
			want = []string{"alpha", "Beta", "Gamma", "lnk-dir", "A.txt", "b.txt", "c.txt", "e.txt", "lnk-in", "Zed.bin"}
		}
		if got := names(p.Entries); !eq(got, want) {
			t.Fatalf("follow=%v entries = %q, want %q", follow, got, want)
		}
		if p.Total != len(want) || p.Page != 1 || p.Pages != 1 {
			t.Fatalf("meta = %d/%d/%d", p.Total, p.Page, p.Pages)
		}
		for _, e := range p.Entries {
			if e.Name == "lnk-in" || e.Name == "lnk-dir" {
				continue
			}
			fi, err := os.Lstat(filepath.Join(f.src, e.Name))
			if err != nil {
				t.Fatal(err)
			}
			if e.Dir != fi.IsDir() || !e.ModTime.Equal(fi.ModTime()) {
				t.Fatalf("%s: dir/mtime mismatch", e.Name)
			}
			if !e.Dir && e.Size != fi.Size() {
				t.Fatalf("%s: size %d != %d", e.Name, e.Size, fi.Size())
			}
			if e.Dir && e.Size != 0 {
				t.Fatalf("%s: dir size %d", e.Name, e.Size)
			}
		}
		if follow {
			for _, e := range p.Entries {
				switch e.Name {
				case "lnk-in":
					if e.Dir || e.Size != 10 {
						t.Fatalf("lnk-in = %+v, want target size 10", e)
					}
				case "lnk-dir":
					if !e.Dir || e.Size != 0 {
						t.Fatalf("lnk-dir = %+v", e)
					}
				}
			}
		}
	}
}

func TestListSubdirectory(t *testing.T) {
	f := newFixture(t, false)
	if err := os.WriteFile(filepath.Join(f.src, "alpha", "in.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := List(context.Background(), f.res, f.target(t, "/iso/linux/alpha/"), 1, 10, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Entries); !eq(got, []string{"in.txt"}) {
		t.Fatalf("got %q", got)
	}
}

func TestListPagination(t *testing.T) {
	f := newFixture(t, false)
	tg := f.target(t, "/iso/linux/")
	p4, err := List(context.Background(), f.res, tg, 4, 2, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p4.Pages != 4 || p4.Total != 8 || len(p4.Entries) != 2 || p4.Page != 4 {
		t.Fatalf("page 4 = %+v", p4)
	}
	if got := names(p4.Entries); !eq(got, []string{"e.txt", "Zed.bin"}) {
		t.Fatalf("page 4 entries %q", got)
	}
	for _, pg := range []int{5, 0, -1} {
		if _, err := List(context.Background(), f.res, tg, pg, 2, "v", nil); !errors.Is(err, ErrNotFound) {
			t.Fatalf("page %d err = %v", pg, err)
		}
	}
	if _, err := List(context.Background(), f.res, tg, 1, 0, "v", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pageSize 0 err = %v", err)
	}

	if err := os.MkdirAll(filepath.Join(f.src, "empty"), 0o750); err != nil {
		t.Fatal(err)
	}
	et := f.target(t, "/iso/linux/empty/")
	p, err := List(context.Background(), f.res, et, 1, 2, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Total != 0 || p.Pages != 1 || len(p.Entries) != 0 {
		t.Fatalf("empty = %+v", p)
	}
	if _, err := List(context.Background(), f.res, et, 2, 2, "v", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty page 2 err = %v", err)
	}
}

func TestListRootAndSection(t *testing.T) {
	f := newFixture(t, false)
	p, err := List(context.Background(), f.res, f.target(t, "/"), 1, 10, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Entries); !eq(got, []string{"iso", "docs"}) {
		t.Fatalf("root = %q (want config order)", got)
	}
	for _, e := range p.Entries {
		if !e.Dir || !e.ModTime.IsZero() || e.Size != 0 {
			t.Fatalf("entry %+v", e)
		}
	}
	p, err = List(context.Background(), f.res, f.target(t, "/iso/"), 1, 10, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(p.Entries); !eq(got, []string{"linux", "other"}) {
		t.Fatalf("section = %q", got)
	}
	p, err = List(context.Background(), f.res, f.target(t, "/docs/"), 1, 10, "v", nil)
	if err != nil || p.Total != 0 || p.Pages != 1 {
		t.Fatalf("empty section = %+v, %v", p, err)
	}
	if _, err := List(context.Background(), f.res, f.target(t, "/"), 2, 10, "v", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("root page 2 err = %v", err)
	}
}

func TestListETag(t *testing.T) {
	f := newFixture(t, false)
	tg := f.target(t, "/iso/linux/")
	re := regexp.MustCompile(`^W/"[A-Za-z0-9_-]{22}"$`)
	a, err := List(context.Background(), f.res, tg, 1, 3, "v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !re.MatchString(a.ETag) {
		t.Fatalf("etag %q", a.ETag)
	}
	b, _ := List(context.Background(), f.res, tg, 1, 3, "v1", nil)
	if a.ETag != b.ETag {
		t.Fatal("etag not stable")
	}
	if c, _ := List(context.Background(), f.res, tg, 2, 3, "v1", nil); c.ETag == a.ETag {
		t.Fatal("page change did not change etag")
	}
	if c, _ := List(context.Background(), f.res, tg, 1, 3, "v2", nil); c.ETag == a.ETag {
		t.Fatal("version change did not change etag")
	}
	// Entries on page 1 are the three dirs; touch one.
	mt := time.Unix(1_700_000_000, 12345)
	if err := os.Chtimes(filepath.Join(f.src, "alpha"), mt, mt); err != nil {
		t.Fatal(err)
	}
	if c, _ := List(context.Background(), f.res, tg, 1, 3, "v1", nil); c.ETag == a.ETag {
		t.Fatal("mtime change did not change etag")
	}
}

func TestListETagNoFieldCollision(t *testing.T) {
	mk := func(es []Entry) string { return etag("v", 1, 10, len(es), es) }
	t0 := time.Unix(1, 0)
	a := mk([]Entry{{Name: "a|b", Size: 1, ModTime: t0}})
	b := mk([]Entry{{Name: "a", Size: 1, ModTime: t0}, {Name: "b", Size: 1, ModTime: t0}})
	if a == b {
		t.Fatal("collision")
	}
	if mk([]Entry{{Name: "a\n", Size: 1, ModTime: t0}}) == mk([]Entry{{Name: "a", Size: 1, ModTime: t0}}) {
		t.Fatal("newline collision")
	}
}

func TestListFileTarget(t *testing.T) {
	f := newFixture(t, false)
	if _, err := List(context.Background(), f.res, f.target(t, "/iso/linux/b.txt"), 1, 10, "v", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestListErrorsHaveNoPath(t *testing.T) {
	f := newFixture(t, false)
	tg := f.target(t, "/iso/linux/")
	_, err := List(context.Background(), f.res, tg, 99, 2, "v", nil)
	if err == nil || !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if s := err.Error(); regexp.MustCompile(`/|tmp`).MatchString(s) {
		t.Fatalf("error leaks: %q", s)
	}
	_ = f.res.Close()
	if _, err := List(context.Background(), f.res, tg, 1, 2, "v", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closed err = %v", err)
	}
}

func TestVirtualETagZeroTime(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	for _, p := range []string{"/", "/iso/"} {
		a, err := List(ctx, f.res, f.target(t, p), 1, 10, "s", nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := List(ctx, f.res, f.target(t, p), 1, 10, "s", nil)
		if a.ETag != b.ETag {
			t.Errorf("%s: etag not stable", p)
		}
	}
	home, _ := List(ctx, f.res, f.target(t, "/"), 1, 10, "s", nil)
	sect, _ := List(ctx, f.res, f.target(t, "/iso/"), 1, 10, "s", nil)
	if home.ETag == sect.ETag {
		t.Error("home and section etags are equal")
	}
	// A zero ModTime hashes as 0, exactly like the Unix epoch's UnixNano.
	zero := []Entry{{Name: "a", Dir: true}}
	epoch := []Entry{{Name: "a", Dir: true, ModTime: time.Unix(0, 0)}}
	if etag("s", 1, 10, 1, zero) != etag("s", 1, 10, 1, epoch) {
		t.Error("zero ModTime does not hash as 0")
	}
}

func TestListContextCancelled(t *testing.T) {
	f := newFixture(t, false)
	for i := range 200 {
		n := filepath.Join(f.src, "many", "f"+strconv.Itoa(i))
		if i == 0 {
			if err := os.Mkdir(filepath.Dir(n), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(n, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := List(ctx, f.res, f.target(t, "/iso/linux/many/"), 1, 10, "s", nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatal("cancellation must not look like not-found")
	}
}

func TestListContextCancelledEmptyDir(t *testing.T) {
	f := newFixture(t, false)
	if err := os.Mkdir(filepath.Join(f.src, "void"), 0o750); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := List(ctx, f.res, f.target(t, "/iso/linux/void/"), 1, 10, "s", nil)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want context.Canceled and not ErrNotFound", err)
	}
}

// countingCtx reports no error for the first okCalls calls to Err, then
// context.Canceled, so the test pins where List polls the context.
type countingCtx struct {
	context.Context
	okCalls int
	calls   int
}

func (c *countingCtx) Err() error {
	c.calls++
	if c.calls > c.okCalls {
		return context.Canceled
	}
	return nil
}

func TestListContextCheckedEvery64Entries(t *testing.T) {
	f := newFixture(t, false)
	for i := range 200 {
		n := filepath.Join(f.src, "bulk", "f"+strconv.Itoa(i))
		if i == 0 {
			if err := os.Mkdir(filepath.Dir(n), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(n, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Err is polled before Open and at entry 0 (both pass), then at entry 64.
	ctx := &countingCtx{Context: context.Background(), okCalls: 2}
	_, err := List(ctx, f.res, f.target(t, "/iso/linux/bulk/"), 1, 10, "s", nil)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want context.Canceled and not ErrNotFound", err)
	}
}

func TestListSkip(t *testing.T) {
	f := newFixture(t, false)
	tg := f.target(t, "/iso/linux/")
	all, err := List(context.Background(), f.res, tg, 1, 100, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	type call struct{ section, source, rel string }
	var calls []call
	skip := func(section, source, rel string) bool {
		calls = append(calls, call{section, source, rel})
		return rel == "b.txt" || rel == "Beta" // directories are never skipped
	}
	p, err := List(context.Background(), f.res, tg, 1, 100, "v", skip)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alpha", "Beta", "Gamma", "A.txt", "c.txt", "e.txt", "Zed.bin"}
	if got := names(p.Entries); !eq(got, want) || p.Total != len(want) {
		t.Fatalf("entries = %q total %d, want %q", names(p.Entries), p.Total, want)
	}
	if p.ETag == all.ETag {
		t.Fatal("ETag unchanged although an entry was dropped")
	}
	for _, c := range calls {
		if c.section != "iso" || c.source != "linux" {
			t.Fatalf("skip called with %+v", c)
		}
	}
	if !slices.Contains(calls, call{"iso", "linux", "b.txt"}) {
		t.Fatalf("skip never asked about b.txt: %v", calls)
	}
	// Nested directories pass the path relative to the source.
	if err := os.WriteFile(filepath.Join(f.src, "alpha", "n.txt"), []byte("n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var nested []string
	if _, err := List(context.Background(), f.res, f.target(t, "/iso/linux/alpha/"), 1, 10, "v", func(_, _, rel string) bool {
		nested = append(nested, rel)
		return false
	}); err != nil {
		t.Fatal(err)
	}
	if !eq(nested, []string{"alpha/n.txt"}) {
		t.Fatalf("nested rels = %q", nested)
	}
	for _, r := range nested {
		if !strings.HasPrefix(r, "alpha/") {
			t.Fatalf("nested rel = %q", r)
		}
	}
}
