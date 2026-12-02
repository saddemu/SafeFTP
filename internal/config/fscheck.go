package config

import (
	"errors"
	"fmt"
	"os"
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

// CheckCacheDir verifies cache_dir exists (creating it 0700 if missing) and
// is writable, by creating and removing a temp file. Messages never include
// the path.
func CheckCacheDir(c *Config) error {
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
