//go:build unix

package integrity

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
)

func mkfifo(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
}

func idleWithin(t *testing.T, h *Hasher) {
	t.Helper()
	select {
	case <-h.Idle():
	case <-time.After(10 * time.Second):
		t.Fatal("worker blocked (FIFO?)")
	}
}

func TestHasherFIFO(t *testing.T) {
	f := newHFix(t)
	mkfifo(t, filepath.Join(f.src, "pipe"))
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("pipe"))
	idleWithin(t, h)
	if _, ok := f.cache.Get("pub/src/pipe"); ok || h.Unreadable("pub/src/pipe") {
		t.Fatal("FIFO must be skipped silently")
	}
}

func TestHasherFIFOSwap(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", []byte("x"))
	h := f.hasher(HasherOptions{})
	h.o.beforeOpen = func(string) {
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		// Not mkfifo(t, ...): t.Skipf must not run on a worker goroutine.
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Error(err)
		}
	}
	h.Enqueue(job("a"))
	idleWithin(t, h)
	if _, ok := f.cache.Get("pub/src/a"); ok || h.Unreadable("pub/src/a") {
		t.Fatal("swapped-in FIFO must be skipped silently")
	}
	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestHasherSkipsSymlinkWhenNotFollowing(t *testing.T) {
	f := newHFix(t)
	f.write("real", []byte("x"))
	if err := os.Symlink("real", filepath.Join(f.src, "link")); err != nil {
		t.Fatal(err)
	}
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("link"), job("real"))
	idleWithin(t, h)
	if _, ok := f.cache.Get("pub/src/link"); ok {
		t.Fatal("symlink hashed although the resolver does not follow symlinks")
	}
	if _, ok := f.cache.Get("pub/src/real"); !ok {
		t.Fatal("regular file not hashed")
	}
}

func TestHasherSymlinkSwapNotFollowing(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", []byte("aaa"))
	f.write("b", []byte("bbb"))
	h := f.hasher(HasherOptions{})
	h.o.beforeOpen = func(string) {
		if err := os.Remove(p); err != nil {
			t.Error(err)
			return
		}
		if err := os.Symlink("b", p); err != nil {
			t.Error(err)
		}
	}
	h.Enqueue(job("a"))
	idleWithin(t, h)
	if e, ok := f.cache.Get("pub/src/a"); ok {
		t.Fatalf("symlink swapped in after the Lstat was hashed: %+v", e)
	}
	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func newFollowFix(t *testing.T) *hfix {
	t.Helper()
	f := newHFix(t)
	_ = f.res.Close()
	res, err := resolve.New([]config.Section{{Name: "pub", Sources: []config.Source{{Name: "src", Path: f.src}}}}, resolve.Options{FollowSymlinks: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Close() })
	f.res = res
	return f
}

func TestHasherFollowsInRootSymlink(t *testing.T) {
	f := newFollowFix(t)
	f.write("real", []byte("payload"))
	if err := os.Symlink("real", filepath.Join(f.src, "link")); err != nil {
		t.Fatal(err)
	}
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("link"))
	idleWithin(t, h)
	e, ok := f.cache.Get("pub/src/link")
	if !ok || e.SHA256 != sum([]byte("payload")) {
		t.Fatalf("link not hashed under its own key: %+v ok=%v", e, ok)
	}
	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestHasherFollowSkipsFIFOAndOutsideLinks(t *testing.T) {
	f := newFollowFix(t)
	mkfifo(t, filepath.Join(f.src, "pipe"))
	if err := os.Symlink("pipe", filepath.Join(f.src, "tofifo")); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(f.src, "out")); err != nil {
		t.Fatal(err)
	}
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("tofifo"), job("out"))
	idleWithin(t, h)
	for _, k := range []string{"pub/src/tofifo", "pub/src/out"} {
		if _, ok := f.cache.Get(k); ok || h.Unreadable(k) {
			t.Fatalf("%s must be skipped silently", k)
		}
	}
	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A file that was hashed and then became unreadable keeps its mtime, so its
// cache entry would still match the stat tuple. The hasher must drop it.
func TestHasherUnreadableDropsEntry(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", []byte("data"))
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("a"))
	f.wait(h)
	if _, ok := f.cache.Get("pub/src/a"); !ok {
		t.Fatal("precondition: file must be hashed")
	}
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if fh, err := os.Open(p); err == nil {
		_ = fh.Close()
		t.Skip("file stays readable (root?)")
	}
	h.Enqueue(job("a"))
	f.wait(h)
	if !h.Unreadable("pub/src/a") {
		t.Fatal("file not marked unreadable")
	}
	if _, ok := f.cache.Get("pub/src/a"); ok {
		t.Fatal("stale entry of an unreadable file kept")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	h.Enqueue(job("a"))
	f.wait(h)
	if h.Unreadable("pub/src/a") {
		t.Fatal("still unreadable after chmod back")
	}
	if got, ok := f.cache.Get("pub/src/a"); !ok || got.SHA256 != sum([]byte("data")) {
		t.Fatalf("entry after chmod back = %+v ok=%v", got, ok)
	}
}

// TestHasherLogNoHostPath: an open failure is logged with the relative key
// and the error kind, never the source's host path.
func TestHasherLogNoHostPath(t *testing.T) {
	f := newHFix(t)
	p := f.write("loop", []byte("x"))
	h := f.hasher(HasherOptions{})
	h.o.beforeOpen = func(string) {
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		if err := os.Symlink("loop", p); err != nil { // self-loop: ELOOP on open
			t.Error(err)
		}
	}
	h.Enqueue(job("loop"))
	idleWithin(t, h)
	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	out := f.buf.String()
	if !strings.Contains(out, "pub/src/loop") || !strings.Contains(out, "hash: open failed") {
		t.Fatalf("expected open-failed record with the key:\n%s", out)
	}
	if !strings.Contains(out, syscall.ELOOP.Error()) {
		t.Fatalf("error kind missing:\n%s", out)
	}
	if strings.Contains(out, f.src) {
		t.Fatalf("host path leaked into the log:\n%s", out)
	}
}
