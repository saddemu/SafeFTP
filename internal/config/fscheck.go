package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckFilesystem verifies each source is an existing directory. A writable
// source yields a warning, or an error when Strict is set. Messages identify
// sources by section and source name, never by path.
func CheckFilesystem(c *Config) (warnings []string, err error) {
	var errs []error
	for _, s := range c.Sections {
		for _, src := range s.Sources {
			fi, statErr := os.Stat(src.Path)
			if statErr != nil {
				errs = append(errs, fmt.Errorf("source %q in section %q is not accessible", src.Name, s.Name))
				continue
			}
			if !fi.IsDir() {
				errs = append(errs, fmt.Errorf("source %q in section %q is not a directory", src.Name, s.Name))
				continue
			}
			if writableDir(src.Path) {
				msg := fmt.Sprintf("source %q in section %q is writable; mount it read-only", src.Name, s.Name)
				if c.Strict {
					errs = append(errs, errors.New(msg))
				} else {
					warnings = append(warnings, msg)
				}
			}
		}
	}
	return warnings, errors.Join(errs...)
}

// CheckCacheDir first rejects a cache_dir inside (or equal to) any source:
// the cache would then be served. It verifies cache_dir exists (creating it 0700 if missing) and
// is writable, by creating and removing a temp file. Messages never include
// the path.
func CheckCacheDir(c *Config) error {
	if cacheInsideSource(c) {
		return errors.New("cache_dir must not be inside a source")
	}
	if err := os.MkdirAll(c.CacheDir, 0o700); err != nil {
		return errors.New("cache_dir cannot be created or is not a directory")
	}
	f, err := os.CreateTemp(c.CacheDir, ".safeftp-probe-*")
	if err != nil {
		return errors.New("cache_dir is not writable")
	}
	name := f.Name()
	_ = f.Close()
	if err := os.Remove(name); err != nil {
		return errors.New("cache_dir is not writable")
	}
	return nil
}

// cacheInsideSource reports whether cache_dir is a source or below one, after
// resolving symlinks. A cache_dir that does not exist yet is resolved through
// its nearest existing ancestor, so nothing is created before the check.
func cacheInsideSource(c *Config) bool {
	cache := resolveExisting(c.CacheDir)
	for _, s := range c.Sections {
		for _, src := range s.Sources {
			root := resolveExisting(src.Path)
			if cache == root || strings.HasPrefix(cache, strings.TrimSuffix(root, string(filepath.Separator))+string(filepath.Separator)) {
				return true
			}
		}
	}
	return false
}

// resolveExisting returns the absolute path with symlinks resolved as far as
// it exists; the missing tail is appended unchanged.
func resolveExisting(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	var tail []string
	for cur := p; ; {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
