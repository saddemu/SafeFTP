//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package integrity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLockCacheDirExclusive(t *testing.T) {
	dir := t.TempDir()
	rel1, err := LockCacheDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockCacheDir(dir); !errors.Is(err, ErrCacheLocked) {
		t.Fatalf("second lock err = %v, want ErrCacheLocked", err)
	}
	rel1()
	rel2, err := LockCacheDir(dir)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	rel2()
	if _, err := os.Stat(filepath.Join(dir, ".lock")); err != nil {
		t.Fatalf(".lock missing: %v", err)
	}
}
