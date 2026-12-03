//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package integrity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// LockCacheDir takes an exclusive, non-blocking advisory flock on
// <dir>/.lock and returns the function that releases it. The lock also ends
// when the process dies. It fails with ErrCacheLocked when another process
// holds it.
func LockCacheDir(dir string) (release func(), err error) {
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // operator-configured cache dir
	if err != nil {
		return nil, fmt.Errorf("integrity: open cache lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrCacheLocked
		}
		return nil, fmt.Errorf("integrity: lock cache: %w", err)
	}
	return func() { _ = f.Close() }, nil // closing drops the flock
}
