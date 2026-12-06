package integrity

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/fsid"
)

const (
	shaA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testLogger() (*slog.Logger, *syncBuf) {
	buf := &syncBuf{}
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), buf
}

func entry(sha string) Entry {
	return Entry{Dev: 1, Ino: 2, Size: 3, MtimeNS: 4, SHA256: sha}
}

func TestCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	log, _ := testLogger()
	c, err := OpenCache(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	if c.Dirty() {
		t.Fatal("fresh cache must not be dirty")
	}
	c.Put("pub/src/a.bin", entry(shaA))
	if !c.Dirty() {
		t.Fatal("Put must mark dirty")
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if c.Dirty() {
		t.Fatal("Save must clear dirty")
	}
	c2, err := OpenCache(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := c2.Get("pub/src/a.bin")
	if !ok || got != entry(shaA) {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
	if keys := c2.Keys(); len(keys) != 1 || keys[0] != "pub/src/a.bin" {
		t.Fatalf("keys = %v", keys)
	}
	c2.Delete("pub/src/a.bin")
	if _, ok := c2.Get("pub/src/a.bin"); ok || !c2.Dirty() {
		t.Fatal("Delete must remove and mark dirty")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "hashes.json"))
	for _, k := range []string{`"dev"`, `"ino"`, `"size"`, `"mtime_ns"`, `"sha256"`} {
		if !strings.Contains(string(raw), k) {
			t.Errorf("missing json key %s in %s", k, raw)
		}
	}
}

func TestCacheLookupTuple(t *testing.T) {
	log, _ := testLogger()
	c, err := OpenCache(t.TempDir(), log)
	if err != nil {
		t.Fatal(err)
	}
	c.Put("k/s/f", entry(shaA))
	base := fsid.ID{Dev: 1, Ino: 2, Size: 3, MtimeNS: 4}
	if sha, ok := c.Lookup("k/s/f", base); !ok || sha != shaA {
		t.Fatalf("exact tuple: %q %v", sha, ok)
	}
	cases := map[string]fsid.ID{
		"dev":   {Dev: 9, Ino: 2, Size: 3, MtimeNS: 4},
		"ino":   {Dev: 1, Ino: 9, Size: 3, MtimeNS: 4},
		"size":  {Dev: 1, Ino: 2, Size: 9, MtimeNS: 4},
		"mtime": {Dev: 1, Ino: 2, Size: 3, MtimeNS: 9},
	}
	for name, id := range cases {
		if sha, ok := c.Lookup("k/s/f", id); ok || sha != "" {
			t.Errorf("%s change still matched: %q %v", name, sha, ok)
		}
	}
	if _, ok := c.Lookup("missing", base); ok {
		t.Error("missing key matched")
	}
}

func TestCacheLoadMissing(t *testing.T) {
	log, buf := testLogger()
	c, err := OpenCache(t.TempDir(), log)
	if err != nil || len(c.Keys()) != 0 {
		t.Fatalf("err=%v keys=%v", err, c.Keys())
	}
	if strings.Contains(buf.String(), "WARN") {
		t.Fatalf("unexpected warn: %s", buf.String())
	}
}

func TestCacheLoadCorrupt(t *testing.T) {
	good := `"ok/s/f":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA + `"}`
	cases := []struct {
		name     string
		content  string
		wantKeys int
	}{
		{"truncated", `{"a/b/c":{"dev":1,"ino`, 0},
		{"wrong type", `{"a/b/c":{"size":"x"}}`, 0},
		{"short sha", `{"a/b/c":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA[:63] + `"}}`, 0},
		{"uppercase sha", `{"a/b/c":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + strings.ToUpper(shaA) + `"}}`, 0},
		{"dotdot key", `{"../x":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA + `"}, ` + good + `}`, 1},
		{"leading slash", `{"/x/y/z":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA + `"}}`, 0},
		{"empty segment", `{"a//b":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA + `"}}`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "hashes.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			log, buf := testLogger()
			c, err := OpenCache(dir, log)
			if err != nil {
				t.Fatal(err)
			}
			if n := len(c.Keys()); n != tc.wantKeys {
				t.Errorf("keys = %d, want %d", n, tc.wantKeys)
			}
			if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
				t.Errorf("warns = %d, want 1: %s", n, buf.String())
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("corrupt file not moved aside: %v", err)
			}
			m, _ := filepath.Glob(path + ".corrupt-*")
			if len(m) != 1 {
				t.Errorf("aside files = %v", m)
			}
		})
	}
}

func TestCacheLoadOversize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hashes.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxCacheFile + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	log, buf := testLogger()
	c, err := OpenCache(dir, log)
	if err != nil || len(c.Keys()) != 0 {
		t.Fatalf("err=%v", err)
	}
	if strings.Count(buf.String(), "level=WARN") != 1 {
		t.Errorf("want one warn: %s", buf.String())
	}
	if m, _ := filepath.Glob(path + ".corrupt-*"); len(m) != 1 {
		t.Errorf("aside files = %v", m)
	}
}

func TestCacheSaveAtomic(t *testing.T) {
	dir := t.TempDir()
	log, _ := testLogger()
	c, err := OpenCache(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	c.Put("a/b/c", entry(shaA))
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "hashes.json")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("leftover files: %v", ents)
	}
	before, _ := os.ReadFile(path)

	// Injected failure at the rename step: old file intact, no tmp left,
	// still dirty so a later Save retries.
	c.Put("a/b/d", entry(shaB))
	boom := errors.New("boom")
	c.rename = func(string, string) error { return boom }
	if err := c.Save(); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Error("old file changed after failed rename")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("tmp leaked: %v", ents)
	}
	if !c.Dirty() {
		t.Error("failed Save must stay dirty")
	}
	c.rename = os.Rename
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c2, _ := OpenCache(dir, log)
	if _, ok := c2.Get("a/b/d"); !ok {
		t.Error("retry did not persist")
	}
}

func TestCacheSaveNoopWhenClean(t *testing.T) {
	dir := t.TempDir()
	log, _ := testLogger()
	c, _ := OpenCache(dir, log)
	calls := 0
	c.rename = func(a, b string) error { calls++; return os.Rename(a, b) }
	if err := c.Save(); err != nil || calls != 0 {
		t.Fatalf("clean save: err=%v calls=%d", err, calls)
	}
	if _, err := os.Stat(filepath.Join(dir, "hashes.json")); !errors.Is(err, os.ErrNotExist) {
		t.Error("clean Save must not create the file")
	}
}

func TestCacheConcurrent(t *testing.T) {
	dir := t.TempDir()
	log, _ := testLogger()
	c, err := OpenCache(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				k := fmt.Sprintf("s/p/%d-%d", g, i%10)
				c.Put(k, Entry{Dev: 1, Ino: uint64(i), Size: 1, MtimeNS: 1, SHA256: shaA})
				c.Lookup(k, fsid.ID{Dev: 1, Ino: uint64(i), Size: 1, MtimeNS: 1})
				c.Keys()
				c.Dirty()
				if i%50 == 0 {
					if err := c.Save(); err != nil {
						t.Error(err)
					}
				}
			}
		}()
	}
	wg.Wait()
	if n := len(c.Keys()); n != 80 {
		t.Fatalf("keys = %d, want 80", n)
	}
}

func TestCacheLoadNonRegular(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs unix special files")
	}
	for _, target := range []string{"/dev/zero", "/dev/null"} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "hashes.json")
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			log, buf := testLogger()
			done := make(chan error, 1)
			var c *Cache
			go func() {
				var err error
				c, err = OpenCache(dir, log)
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("OpenCache did not return")
			}
			if len(c.Keys()) != 0 {
				t.Errorf("keys = %v", c.Keys())
			}
			if strings.Count(buf.String(), "level=WARN") != 1 {
				t.Errorf("want one warn: %s", buf.String())
			}
		})
	}
}

func TestCacheQuarantineNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hashes.json")
	log, _ := testLogger()
	var contents []string
	for i := 0; i < 3; i++ {
		c := fmt.Sprintf("{bad%d", i)
		contents = append(contents, c)
		if err := os.WriteFile(path, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenCache(dir, log); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := filepath.Glob(path + ".corrupt-*")
	if len(m) != 3 {
		t.Fatalf("aside files = %v, want 3", m)
	}
	var got []string
	for _, f := range m {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(b))
	}
	sort.Strings(got)
	if !slices.Equal(got, contents) {
		t.Fatalf("evidence overwritten: %v want %v", got, contents)
	}
}

func TestCacheLoadMissingFields(t *testing.T) {
	full := `"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA + `"`
	for _, drop := range []string{`"dev":1,`, `"ino":2,`, `"size":3,`, `"mtime_ns":4,`} {
		content := `{"a/b/c":{` + strings.Replace(full, drop, "", 1) + `}}`
		t.Run(drop, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "hashes.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			log, buf := testLogger()
			c, err := OpenCache(dir, log)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Keys()) != 0 {
				t.Errorf("accepted entry with missing field: %v", c.Keys())
			}
			if strings.Count(buf.String(), "level=WARN") != 1 {
				t.Errorf("want one warn: %s", buf.String())
			}
			if m, _ := filepath.Glob(path + ".corrupt-*"); len(m) != 1 {
				t.Errorf("aside = %v", m)
			}
		})
	}
	t.Run("sha only", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "hashes.json"), []byte(`{"a/b/c":{"sha256":"`+shaA+`"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		log, _ := testLogger()
		c, _ := OpenCache(dir, log)
		if len(c.Keys()) != 0 {
			t.Errorf("accepted: %v", c.Keys())
		}
	})
	t.Run("zero values allowed", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "hashes.json"), []byte(`{"a/b/c":{"dev":0,"ino":0,"size":0,"mtime_ns":0,"sha256":"`+shaA+`"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		log, buf := testLogger()
		c, _ := OpenCache(dir, log)
		if len(c.Keys()) != 1 || strings.Contains(buf.String(), "WARN") {
			t.Errorf("keys=%v log=%s", c.Keys(), buf.String())
		}
	})
}

func TestCacheQuarantineLstatError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hashes.json")
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, buf := testLogger()
	var calls int
	lstat := func(name string) (os.FileInfo, error) {
		if strings.Contains(name, ".corrupt-") {
			calls++
			return nil, &os.PathError{Op: "lstat", Path: name, Err: syscall.EACCES}
		}
		return os.Lstat(name)
	}
	done := make(chan *Cache, 1)
	go func() {
		c, err := openCache(dir, log, lstat)
		if err != nil {
			t.Error(err)
		}
		done <- c
	}()
	select {
	case c := <-done:
		if c == nil || len(c.Keys()) != 0 {
			t.Fatalf("cache = %v", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("quarantine probe loops on lstat error")
	}
	if calls != 1 {
		t.Errorf("lstat calls = %d, want 1", calls)
	}
	if strings.Count(buf.String(), "level=WARN") != 1 {
		t.Errorf("want one warn: %s", buf.String())
	}
	if m, _ := filepath.Glob(path + ".corrupt-*"); len(m) != 0 {
		t.Errorf("unexpected aside files %v", m)
	}
}

// A hashes.json with some invalid entries is quarantined, but its valid
// remainder is kept, marked dirty and written back by the next Save.
func TestCachePartialRecoveryResaves(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hashes.json")
	good := `"ok/s/f":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA + `"}`
	bad := `"../x":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + shaA + `"}`
	if err := os.WriteFile(path, []byte("{"+bad+","+good+"}"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, _ := testLogger()
	c, err := OpenCache(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Dirty() {
		t.Fatal("cache recovered from a quarantined file is not marked dirty")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hashes.json present before the re-save: %v", err)
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if c.Dirty() {
		t.Error("cache still dirty after Save")
	}
	log2, buf2 := testLogger()
	again, err := OpenCache(dir, log2)
	if err != nil {
		t.Fatal(err)
	}
	if keys := again.Keys(); len(keys) != 1 || keys[0] != "ok/s/f" {
		t.Fatalf("re-saved keys = %v, want [ok/s/f]", keys)
	}
	if strings.Contains(buf2.String(), "WARN") {
		t.Errorf("re-saved file still reports corruption: %s", buf2.String())
	}
}
