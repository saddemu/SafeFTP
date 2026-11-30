//go:build unix

package resolve

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
)

// watchdog is how long a Resolve or Open may take before it counts as blocked.
const watchdog = time.Second

// within fails the test if fn does not return within the watchdog. A
// blocking open of a FIFO would otherwise hang the test binary.
func within(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(watchdog):
		t.Fatal("call blocked")
	}
}

func TestResolveFIFO(t *testing.T) {
	fx := newFixture(t)
	pipe := filepath.Join(fx.src, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if err := os.Symlink("pipe", filepath.Join(fx.src, "pipe-link")); err != nil {
		t.Fatal(err)
	}
	for _, follow := range []bool{false, true} {
		r := fx.resolver(t, follow)
		for _, p := range []string{"/iso/linux/pipe", "/iso/linux/pipe/", "/iso/linux/pipe-link"} {
			var err error
			within(t, func() { _, err = r.Resolve(p) })
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("follow=%v Resolve(%q) = %v, want ErrNotFound", follow, p, err)
			}
		}
		// A forged target carrying the FIFO's own FileInfo must not be
		// opened either: the mode is checked before any open.
		fi, err := os.Lstat(pipe)
		if err != nil {
			t.Fatal(err)
		}
		forged := Target{Section: "iso", Source: "linux", Rel: []string{"pipe"}, Info: fi}
		within(t, func() {
			f, oerr := r.Open(forged)
			if f != nil {
				_ = f.Close()
			}
			err = oerr
		})
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("follow=%v Open(forged FIFO) = %v, want ErrNotFound", follow, err)
		}
	}
}

func TestResolveSocket(t *testing.T) {
	// Unix socket paths are short (104 bytes on darwin); use a short dir.
	dir, err := os.MkdirTemp("", "sft")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Skipf("unix socket unavailable: %v", err)
	}
	defer func() { _ = l.Close() }()
	r, err := New([]config.Section{{Name: "x", Sources: []config.Source{{Name: "y", Path: dir}}}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := r.Resolve("/x/y/s"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve(socket) = %v, want ErrNotFound", err)
	}
}

func TestResolveDevice(t *testing.T) {
	if _, err := os.Lstat("/dev/null"); err != nil {
		t.Skip("/dev/null missing")
	}
	for _, follow := range []bool{false, true} {
		r, err := New([]config.Section{{Name: "dev", Sources: []config.Source{{Name: "dev", Path: "/dev"}}}},
			Options{FollowSymlinks: follow})
		if err != nil {
			t.Fatal(err)
		}
		var rerr error
		within(t, func() { _, rerr = r.Resolve("/dev/dev/null") })
		if !errors.Is(rerr, ErrNotFound) {
			t.Errorf("follow=%v Resolve(/dev/dev/null) = %v, want ErrNotFound", follow, rerr)
		}
		fi, err := os.Lstat("/dev/null")
		if err != nil {
			t.Fatal(err)
		}
		f, oerr := r.Open(Target{Section: "dev", Source: "dev", Rel: []string{"null"}, Info: fi})
		if f != nil {
			_ = f.Close()
		}
		if !errors.Is(oerr, ErrNotFound) {
			t.Errorf("follow=%v Open(forged /dev/null) = %v, want ErrNotFound", follow, oerr)
		}
		_ = r.Close()
	}
}

func TestResolveUnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	fx := newFixture(t)
	locked := filepath.Join(fx.src, "locked")
	if err := os.Mkdir(locked, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "c.iso"), []byte("c"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o750) }) //nolint:gosec // restore so TempDir cleanup can remove it
	for _, follow := range []bool{false, true} {
		r := fx.resolver(t, follow)
		_, err := r.Resolve("/iso/linux/locked/c.iso")
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("follow=%v: %v, want ErrNotFound (EACCES)", follow, err)
		} else {
			assertCleanErr(t, fx, err)
		}
		// The directory itself resolves, but cannot be opened.
		tgt, err := r.Resolve("/iso/linux/locked/")
		if err != nil {
			t.Fatalf("follow=%v Resolve(locked/): %v", follow, err)
		}
		if f, err := r.Open(tgt); !errors.Is(err, ErrNotFound) || f != nil {
			t.Errorf("follow=%v Open(locked) = %v, %v", follow, f, err)
		}
	}
}

// TestOpenFIFOSwap swaps a resolved file for a FIFO before Open. The target
// carries the regular file's Info, so the pre-open mode check passes and
// only O_NONBLOCK keeps the open from blocking (no writer exists).
func TestOpenFIFOSwap(t *testing.T) {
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
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	var oerr error
	within(t, func() {
		f, err := r.Open(tgt)
		if f != nil {
			_ = f.Close()
		}
		oerr = err
	})
	if !errors.Is(oerr, ErrNotFound) {
		t.Fatalf("Open after FIFO swap = %v, want ErrNotFound", oerr)
	}
}

func fdCount(t *testing.T) int {
	t.Helper()
	for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
		if ents, err := os.ReadDir(dir); err == nil {
			return len(ents)
		}
	}
	t.Skip("no fd directory available")
	return 0
}

func TestNewClosesRootsOnFailure(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.Mkdir(good, 0o750); err != nil {
		t.Fatal(err)
	}
	secs := []config.Section{{Name: "iso", Sources: []config.Source{
		{Name: "ok", Path: good},
		{Name: "bad", Path: filepath.Join(dir, "missing")},
	}}}
	fail := func() {
		if r, err := New(secs, Options{}); err == nil {
			_ = r.Close()
			t.Fatal("New succeeded")
		}
	}
	fail() // warm up lazy runtime fds
	before := fdCount(t)
	for range 50 {
		fail()
	}
	if after := fdCount(t); after != before {
		t.Errorf("fd count %d -> %d: roots leaked on failure", before, after)
	}
}
