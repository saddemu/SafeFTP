package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fsConfig(path string) *Config {
	c := validConfig()
	c.Sections = []Section{{Name: "iso", Sources: []Source{{Name: "linux", Path: path}}}}
	return c
}

func TestCheckFilesystem(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "gone-dir")
		_, err := CheckFilesystem(fsConfig(p))
		if err == nil || !strings.Contains(err.Error(), `"linux"`) || strings.Contains(err.Error(), "gone-dir") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("regular file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := CheckFilesystem(fsConfig(p))
		if err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("writable warns", func(t *testing.T) {
		d := t.TempDir()
		w, err := CheckFilesystem(fsConfig(d))
		if err != nil {
			t.Fatal(err)
		}
		if len(w) != 1 || !strings.Contains(w[0], "writable") || strings.Contains(w[0], d) {
			t.Fatalf("warnings = %v", w)
		}
	})
	t.Run("strict errors", func(t *testing.T) {
		c := fsConfig(t.TempDir())
		c.Strict = true
		w, err := CheckFilesystem(c)
		if err == nil || !strings.Contains(err.Error(), "writable") {
			t.Fatalf("err = %v, warnings = %v", err, w)
		}
	})
	t.Run("read-only no warning", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses permission bits")
		}
		d := t.TempDir()
		if err := os.Chmod(d, 0o555); err != nil { //nolint:gosec // G302: test needs a read-only directory
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(d, 0o700) }) //nolint:gosec // G302: restore so TempDir cleanup works
		w, err := CheckFilesystem(fsConfig(d))
		if err != nil || len(w) != 0 {
			t.Fatalf("warnings = %v, err = %v", w, err)
		}
	})
}

func TestCacheDirWritable(t *testing.T) {
	t.Run("missing is created 0700", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "a", "cache")
		c := validConfig()
		c.CacheDir = d
		if err := CheckCacheDir(c); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() {
			t.Fatalf("not created: %v", err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Errorf("mode = %v", fi.Mode().Perm())
		}
		if ents, _ := os.ReadDir(d); len(ents) != 0 {
			t.Errorf("probe file left behind: %d entries", len(ents))
		}
	})
	t.Run("read-only", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("permission bits not enforced")
		}
		d := filepath.Join(t.TempDir(), "ro")
		if err := os.Mkdir(d, 0o500); err != nil {
			t.Fatal(err)
		}
		c := validConfig()
		c.CacheDir = d
		err := CheckCacheDir(c)
		if err == nil || !strings.Contains(err.Error(), "cache_dir") || strings.Contains(err.Error(), d) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("file instead of dir", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		c := validConfig()
		c.CacheDir = p
		err := CheckCacheDir(c)
		if err == nil || !strings.Contains(err.Error(), "cache_dir") || strings.Contains(err.Error(), p) {
			t.Fatalf("err = %v", err)
		}
	})
}

func cacheInSourceConfig(src, cache string) *Config {
	c := validConfig()
	c.Sections = []Section{{Name: "docs", Sources: []Source{{Name: "main", Path: src}}}}
	c.CacheDir = cache
	return c
}

func TestCacheDirInsideSourceRejected(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "data")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if runtime.GOOS != "windows" {
		if err := os.Symlink(src, link); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name, cache string
		reject      bool
	}{
		{"same dir", src, true},
		{"existing child", filepath.Join(src, "cache"), true},
		{"missing nested child", filepath.Join(src, "a", "b", "cache"), true},
		{"sibling with shared prefix", filepath.Join(root, "data-cache"), false},
		{"outside", filepath.Join(root, "cache"), false},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases,
			struct {
				name, cache string
				reject      bool
			}{"via symlink", filepath.Join(link, "cache"), true})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckCacheDir(cacheInSourceConfig(src, tc.cache))
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "cache_dir") || !strings.Contains(err.Error(), "source") ||
					strings.Contains(err.Error(), root) {
					t.Fatalf("err = %v, want a path-free cache_dir inside source error", err)
				}
				if _, statErr := os.Stat(filepath.Join(src, "a")); statErr == nil {
					t.Fatal("rejected cache_dir was created inside the source")
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestCacheDirContainsSourceAllowed(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "cache", "data")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	// The cache holds the source, not the reverse: nothing of the cache is served.
	if err := CheckCacheDir(cacheInSourceConfig(src, filepath.Join(root, "cache"))); err != nil {
		t.Fatal(err)
	}
}
