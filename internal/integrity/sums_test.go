package integrity

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
)

// hashAll hashes the given relative files and waits for the hasher.
func hashAll(t *testing.T, f *hfix, rels ...string) *Hasher {
	t.Helper()
	h := f.hasher(HasherOptions{})
	jobs := make([]Job, len(rels))
	for i, r := range rels {
		jobs[i] = job(r)
	}
	h.Enqueue(jobs...)
	f.wait(h)
	return h
}

func TestSumsBasic(t *testing.T) {
	f := newHFix(t)
	f.write("b.txt", []byte("bee"))
	f.write("a.txt", []byte("ay"))
	f.write("Z.txt", []byte("upper"))
	f.write(".hidden", []byte("h"))
	if err := os.Mkdir(filepath.Join(f.src, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.src, "sub", "c.txt"), []byte("c"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := hashAll(t, f, "a.txt", "b.txt", "Z.txt")
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := sum([]byte("upper")) + "  Z.txt\n" + sum([]byte("ay")) + "  a.txt\n" + sum([]byte("bee")) + "  b.txt\n"
	if string(r.Body) != want || !r.Complete || r.Missing != 0 {
		t.Fatalf("got %q complete=%v missing=%d, want %q", r.Body, r.Complete, r.Missing, want)
	}
}

func TestSumsSubdirectory(t *testing.T) {
	f := newHFix(t)
	if err := os.Mkdir(filepath.Join(f.src, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("top", []byte("t"))
	f.write("sub/c", []byte("c"))
	h := hashAll(t, f, "sub/c")
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", []string{"sub"})
	if err != nil {
		t.Fatal(err)
	}
	if want := sum([]byte("c")) + "  c\n"; string(r.Body) != want || !r.Complete {
		t.Fatalf("got %q complete=%v", r.Body, r.Complete)
	}
}

func TestSumsIncomplete(t *testing.T) {
	f := newHFix(t)
	f.write("done", []byte("d"))
	f.write("todo", []byte("t"))
	h := hashAll(t, f, "done")
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Complete || r.Missing != 1 {
		t.Fatalf("complete=%v missing=%d, want false/1", r.Complete, r.Missing)
	}
}

func TestSumsEmptyDir(t *testing.T) {
	f := newHFix(t)
	h := f.hasher(HasherOptions{})
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", nil)
	if err != nil || len(r.Body) != 0 || !r.Complete || r.Missing != 0 {
		t.Fatalf("got %+v err=%v", r, err)
	}
}

func TestSumsStaleEntry(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", []byte("old"))
	h := hashAll(t, f, "a")
	if err := os.WriteFile(p, []byte("newer content"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Complete || r.Missing != 1 || len(r.Body) != 0 {
		t.Fatalf("stale entry published: %+v", r)
	}
}

func TestSumsSkipsUnreadable(t *testing.T) {
	f := newHFix(t)
	f.write("ok", []byte("o"))
	p := f.write("secret", []byte("s"))
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(p); err == nil { // running as root: cannot make it unreadable
		_ = f.Close()
		t.Skip("file stays readable (root?)")
	}
	h := hashAll(t, f, "ok", "secret")
	if !h.Unreadable("pub/src/secret") {
		t.Fatal("precondition: hasher must mark the file unreadable")
	}
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := sum([]byte("o")) + "  ok\n"; string(r.Body) != want || !r.Complete {
		t.Fatalf("got %q complete=%v", r.Body, r.Complete)
	}
}

func TestSumsUnknownDirIsNotFound(t *testing.T) {
	f := newHFix(t)
	h := f.hasher(HasherOptions{})
	for _, rel := range [][]string{{"nope"}, {"a", "b"}} {
		_, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", rel)
		if !errors.Is(err, resolve.ErrNotFound) || strings.Contains(err.Error(), f.src) {
			t.Fatalf("rel %v: err = %v", rel, err)
		}
	}
	if _, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "zzz", nil); !errors.Is(err, resolve.ErrNotFound) {
		t.Fatalf("unknown source: err = %v", err)
	}
}

// Names with a backslash, LF or CR fail resolve.SafeName, so BuildSums never
// lists them; the escaping is defence in depth and is tested on sumsLine.
func TestSumsHostileNamesNeverListed(t *testing.T) {
	f := newHFix(t)
	for _, n := range []string{"a\nb", "c\\d", "e\rf"} {
		if err := os.WriteFile(filepath.Join(f.src, n), []byte("x"), 0o600); err != nil {
			t.Skipf("filesystem refuses name %q: %v", n, err)
		}
	}
	f.write("plain", []byte("p"))
	h := hashAll(t, f, "plain")
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := sum([]byte("p")) + "  plain\n"; string(r.Body) != want || !r.Complete {
		t.Fatalf("got %q complete=%v", r.Body, r.Complete)
	}
}

func TestSumsEscaping(t *testing.T) {
	type tc struct{ name, content, line string }
	cases := []tc{
		{"a\nb", "1", `\` + sum([]byte("1")) + `  a\nb` + "\n"},
		{"c\\d", "2", `\` + sum([]byte("2")) + `  c\\d` + "\n"},
		{"e\rf", "3", `\` + sum([]byte("3")) + `  e\rf` + "\n"},
		{"plain", "4", sum([]byte("4")) + "  plain\n"},
	}
	// The exact-line assertion pins the escaping for every case. The real
	// sha256sum round trip uses plain names only: escaped names are unreachable
	// through resolve.SafeName and uutils' escape handling is not guaranteed.
	var body strings.Builder
	var rt []tc
	for _, c := range cases {
		got := sumsLine(sum([]byte(c.content)), c.name)
		if got != c.line {
			t.Fatalf("sumsLine(%q) = %q, want %q", c.name, got, c.line)
		}
		if !strings.ContainsAny(c.name, "\\\n\r") {
			body.WriteString(got)
			rt = append(rt, c)
		}
	}

	bin := coreutilsSha256sum(t)
	if bin == "" {
		if os.Getenv("SAFEFTP_REQUIRE_MINISIGN") == "1" {
			t.Fatal("no GNU/uutils coreutils sha256sum found but SAFEFTP_REQUIRE_MINISIGN=1")
		}
		t.Skip("no GNU/uutils coreutils sha256sum/gsha256sum found; skipping the verification part")
	}
	dir := t.TempDir()
	for _, c := range rt {
		if err := os.WriteFile(filepath.Join(dir, c.name), []byte(c.content), 0o600); err != nil {
			t.Skipf("filesystem refuses name %q: %v", c.name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", "--strict", "SHA256SUMS") //nolint:gosec // G204: fixed binary from LookPath, fixed args
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s -c --strict: %v\n%s", bin, err, out)
	} else {
		t.Logf("%s: %s", bin, out)
	}
}

// coreutilsSha256sum returns a GNU or uutils coreutils sha256sum (the macOS
// /sbin one lacks -c --strict), or "".
func coreutilsSha256sum(t *testing.T) string {
	for _, n := range []string{"gsha256sum", "sha256sum"} {
		bin, err := exec.LookPath(n)
		if err != nil {
			continue
		}
		out, err := exec.Command(bin, "--version").CombinedOutput() //nolint:gosec // G204: binary from LookPath
		if err == nil && (strings.Contains(string(out), "GNU coreutils") || strings.Contains(string(out), "uutils coreutils")) {
			t.Logf("using %s: %s", bin, strings.TrimSpace(string(out)))
			return bin
		}
	}
	return ""
}

func TestSumsFollowedSymlink(t *testing.T) {
	src, outside := t.TempDir(), t.TempDir()
	cdir := t.TempDir()
	for p, d := range map[string]string{
		filepath.Join(src, "real"):         "real-data",
		filepath.Join(outside, "secret"):   "outside-data",
		filepath.Join(src, "sub-target.x"): "sub",
	} {
		if err := os.WriteFile(p, []byte(d), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"link-in": "real", "link-out": filepath.Join(outside, "secret")} {
		if err := os.Symlink(target, filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	res, err := resolve.New([]config.Section{{Name: "pub", Sources: []config.Source{{Name: "src", Path: src}}}}, resolve.Options{FollowSymlinks: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Close() })
	log, _ := testLogger()
	cache, err := OpenCache(cdir, log)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHasher(res, cache, HasherOptions{Wall: farFuture}, log)
	h.Enqueue(job("real"), job("link-in"), job("link-out"), job("sub-target.x"))
	select {
	case <-h.Idle():
	case <-time.After(10 * time.Second):
		t.Fatal("hasher did not go idle")
	}
	r, err := BuildSums(t.Context(), res, cache, h, "pub", "src", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := sum([]byte("real-data")) + "  link-in\n" + sum([]byte("real-data")) + "  real\n" + sum([]byte("sub")) + "  sub-target.x\n"
	if string(r.Body) != want || !r.Complete || r.Missing != 0 {
		t.Fatalf("got %q complete=%v missing=%d, want %q", r.Body, r.Complete, r.Missing, want)
	}
}

func TestSumsMissingJobs(t *testing.T) {
	f := newHFix(t)
	if err := os.Mkdir(filepath.Join(f.src, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("sub/a", []byte("a"))
	f.write("sub/b", []byte("b"))
	f.write("sub/.hid", []byte("h"))
	h := hashAll(t, f, "sub/a")
	r, err := BuildSums(t.Context(), f.res, f.cache, h, "pub", "src", []string{"sub"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Job{{Section: "pub", Source: "src", Rel: "sub/b"}}
	if r.Complete || r.Missing != 1 || len(r.MissingJobs) != 1 || r.MissingJobs[0] != want[0] {
		t.Fatalf("complete=%v missing=%d jobs=%v, want %v", r.Complete, r.Missing, r.MissingJobs, want)
	}
}

// TestBuildSumsCanceledContext: the per-entry check stops a canceled build.
func TestBuildSumsCanceledContext(t *testing.T) {
	f := newHFix(t)
	f.write("a.txt", []byte("a"))
	h := hashAll(t, f, "a.txt")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := BuildSums(ctx, f.res, f.cache, h, "pub", "src", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
