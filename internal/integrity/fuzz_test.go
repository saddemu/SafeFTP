package integrity

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzOpenCache (I-05): loading any hashes.json never panics or fails with
// a non-I/O error, and only valid keys and hashes survive (a corrupt file is
// moved aside, its valid entries are kept).
func FuzzOpenCache(f *testing.F) {
	sha := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	f.Add([]byte(`{"iso/linux/a.iso":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + sha + `"}}`))
	f.Add([]byte(`{"../x":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"` + sha + `"}}`))
	f.Add([]byte(`{"a":{"dev":1,"ino":2,"size":3,"mtime_ns":4,"sha256":"E3B0"}}`))
	f.Add([]byte(`{"a":{"dev":-1}}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, readOnly := range []bool{false, true} {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, cacheFileName), data, 0o600); err != nil {
				t.Fatal(err)
			}
			open := OpenCache
			if readOnly {
				open = OpenCacheReadOnly
			}
			c, err := open(dir, nil)
			if err != nil {
				t.Fatalf("readOnly=%v: %v", readOnly, err)
			}
			for _, k := range c.Keys() {
				e, ok := c.Get(k)
				if !ok || !validKey(k) || !validHex(e.SHA256) {
					t.Fatalf("kept invalid entry %q: %+v", k, e)
				}
			}
		}
	})
}
