//go:build unix

package integrity

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
)

func TestOpenRegular(t *testing.T) {
	src := t.TempDir()
	outside := filepath.Join(t.TempDir(), "o.txt")
	for p, c := range map[string]string{filepath.Join(src, "a.txt"): "a", outside: "o"} {
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := resolve.New([]config.Section{{Name: "s", Sources: []config.Source{{Name: "x", Path: src}}}}, resolve.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Close() }()

	f, err := OpenRegular(res, "s", "x", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	for _, rel := range []string{"link.txt", "pipe"} {
		if _, err := OpenRegular(res, "s", "x", rel); !errors.Is(err, ErrNotRegular) {
			t.Fatalf("%s: err = %v, want ErrNotRegular", rel, err)
		}
	}
	if _, err := OpenRegular(res, "s", "x", "nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: err = %v", err)
	}
	if _, err := OpenRegular(res, "s", "other", "a.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unknown source: err = %v", err)
	}
}

func TestOpenCacheReadOnlyLeavesCorruptFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, cacheFileName)
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := OpenCacheReadOnly(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Dirty() || len(c.Keys()) != 0 {
		t.Fatal("expected empty clean cache")
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "{not json" {
		t.Fatalf("file changed: %v %q", err, b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("dir has %d entries", len(ents))
	}
}
