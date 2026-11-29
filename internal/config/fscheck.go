package config

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const wOK = 0x2 // W_OK, avoids pulling in x/sys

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
			if syscall.Access(src.Path, wOK) == nil {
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
