package fsid

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOfPlain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	mt := time.Unix(1700000000, 123)
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id := Of(fi)
	if id.Size != 3 || id.MtimeNS != mt.UnixNano() {
		t.Fatalf("id = %+v", id)
	}
	if !id.Equal(Of(fi)) {
		t.Fatal("identical stat must be Equal")
	}
	for _, o := range []ID{
		{id.Dev + 1, id.Ino, id.Size, id.MtimeNS},
		{id.Dev, id.Ino + 1, id.Size, id.MtimeNS},
		{id.Dev, id.Ino, id.Size + 1, id.MtimeNS},
		{id.Dev, id.Ino, id.Size, id.MtimeNS + 1},
	} {
		if id.Equal(o) {
			t.Errorf("%+v must differ from %+v", id, o)
		}
	}
}
