package integrity

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadETagKeyCreatesAndReuses(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadETagKey(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != ETagKeySize || bytes.Equal(k1, make([]byte, ETagKeySize)) {
		t.Fatalf("key %x", k1)
	}
	p := filepath.Join(dir, ETagKeyFile)
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	// Written atomically: nothing but the key file is left behind.
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(des) != 1 || des[0].Name() != ETagKeyFile {
		t.Fatalf("dir holds %v", des)
	}
	k2, err := LoadETagKey(dir, nil)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("reload: %x %v, want %x", k2, err, k1)
	}
	k3, err := LoadETagKey(t.TempDir(), nil)
	if err != nil || bytes.Equal(k1, k3) {
		t.Fatalf("another cache dir: %x %v", k3, err)
	}
}

// TestLoadETagKeyReplacesInvalid: a key file of the wrong size or a
// non-regular file is replaced with a fresh key and a WARN (download ETags
// change once, like after a cache wipe); the key is never logged.
func TestLoadETagKeyReplacesInvalid(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, p string){
		"short": func(t *testing.T, p string) { write(t, p, []byte("short")) },
		"long":  func(t *testing.T, p string) { write(t, p, bytes.Repeat([]byte("k"), ETagKeySize+1)) },
		"empty": func(t *testing.T, p string) { write(t, p, nil) },
		"symlink": func(t *testing.T, p string) {
			other := filepath.Join(t.TempDir(), "target")
			write(t, other, bytes.Repeat([]byte("k"), ETagKeySize))
			if err := os.Symlink(other, p); err != nil {
				t.Skip("no symlinks:", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, ETagKeyFile)
			setup(t, p)
			var logs bytes.Buffer
			key, err := LoadETagKey(dir, slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if len(key) != ETagKeySize || bytes.Equal(key, bytes.Repeat([]byte("k"), ETagKeySize)) {
				t.Fatalf("key %x", key)
			}
			if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "etag key") {
				t.Fatalf("no WARN: %q", logs.String())
			}
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() || fi.Size() != ETagKeySize {
				t.Fatalf("key file not replaced: %v %v", fi, err)
			}
			again, err := LoadETagKey(dir, nil)
			if err != nil || !bytes.Equal(again, key) {
				t.Fatalf("replacement not persisted: %x %v", again, err)
			}
		})
	}
}

// TestLoadETagKeyUnreadable: an I/O error other than "missing" fails
// startup instead of silently changing every ETag.
func TestLoadETagKeyUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, ETagKeyFile)
	write(t, p, bytes.Repeat([]byte("k"), ETagKeySize))
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadETagKey(dir, nil); err == nil {
		t.Fatal("unreadable key accepted")
	} else if strings.Contains(err.Error(), "kkkk") {
		t.Fatalf("error leaks key material: %v", err)
	}
}

// TestLoadETagKeyWidePermissionsWarn: a group/world-readable key works but
// is reported.
func TestLoadETagKeyWidePermissionsWarn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, ETagKeyFile)
	want := bytes.Repeat([]byte("k"), ETagKeySize)
	write(t, p, want)
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // G302: the test needs a lax mode
		t.Fatal(err)
	}
	var logs bytes.Buffer
	key, err := LoadETagKey(dir, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || !bytes.Equal(key, want) {
		t.Fatalf("key %x err %v", key, err)
	}
	if !strings.Contains(logs.String(), "level=WARN") || strings.Contains(logs.String(), "kkkk") {
		t.Fatalf("logs %q", logs.String())
	}
}

func TestHousekeepRemovesStaleETagKeyTemps(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, ETagKeyFile+".tmp-1")
	fresh := filepath.Join(dir, ETagKeyFile+".tmp-2")
	write(t, stale, []byte("x"))
	write(t, fresh, []byte("x"))
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	HousekeepCacheDir(dir, time.Now(), nil)
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale temp kept: %v", err)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Fatalf("fresh temp removed: %v", err)
	}
}

func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
