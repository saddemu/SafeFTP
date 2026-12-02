//go:build unix

package fsid

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCtimeMovesOnChmodNotMtime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	c0 := CtimeNS(fi)
	if c0 == 0 {
		t.Fatal("no ctime on a unix stat")
	}
	deadline := time.Now().Add(5 * time.Second)
	for mode := os.FileMode(0o400); ; mode ^= 0o200 {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		fi2, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if c := CtimeNS(fi2); c != c0 {
			if c < c0 || !fi2.ModTime().Equal(fi.ModTime()) {
				t.Fatalf("ctime %d -> %d, mtime %v -> %v", c0, c, fi.ModTime(), fi2.ModTime())
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("ctime never moved after chmod")
		}
		time.Sleep(5 * time.Millisecond) // coarse timestamp granularity
	}
}
