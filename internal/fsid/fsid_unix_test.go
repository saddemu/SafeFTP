//go:build unix

package fsid

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFsidOf(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	id := Of(fi)
	if id.Dev != statField(st.Dev) || id.Ino != statField(st.Ino) {
		t.Fatalf("id = %+v, stat dev=%d ino=%d", id, st.Dev, st.Ino)
	}
	if id.Ino == 0 {
		t.Fatal("inode must be non-zero on unix")
	}
}
