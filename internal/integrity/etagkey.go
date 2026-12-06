package integrity

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
)

const (
	// ETagKeyFile is the name of the download-ETag key in the cache dir.
	ETagKeyFile = "etag.key"
	// ETagKeySize is the key length in bytes.
	ETagKeySize = 32
)

// LoadETagKey returns the key that keys the download ETags (L-01), stored
// as ETagKeySize raw bytes in <dir>/etag.key with mode 0600. It lives and
// dies with the hash cache: keeping it keeps every ETag across restarts.
//
//   - Missing: a random key is created atomically (0600 temp file, fsync,
//     rename, directory fsync).
//   - Invalid (not a regular file, or not exactly ETagKeySize bytes): it is
//     replaced the same way, with a warning; every download ETag changes
//     once, so resumes that send If-Range restart from zero once.
//   - Unreadable (any other I/O error): an error, so the server does not
//     start with ETags that would change on every restart.
//
// A group- or world-accessible key is used but logged at warn level. The
// key itself is never logged. The caller holds the cache-dir lock.
func LoadETagKey(dir string, log *slog.Logger) ([]byte, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	p := filepath.Join(dir, ETagKeyFile)
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return createETagKey(dir)
	case err != nil:
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	case !fi.Mode().IsRegular() || fi.Size() != ETagKeySize:
		log.Warn("etag key invalid, replacing it; download ETags change once", "file", ETagKeyFile)
		return createETagKey(dir)
	}
	f, err := os.Open(p) //nolint:gosec // G304: <cache_dir>/etag.key, operator-configured dir
	if err != nil {
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	defer func() { _ = f.Close() }()
	key, err := io.ReadAll(io.LimitReader(f, ETagKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	if len(key) != ETagKeySize {
		// Changed between Lstat and read.
		log.Warn("etag key invalid, replacing it; download ETags change once", "file", ETagKeyFile)
		return createETagKey(dir)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		log.Warn("etag key is accessible by group or others; chmod 600 it", "file", ETagKeyFile)
	}
	return key, nil
}

// createETagKey writes a fresh random key to <dir>/etag.key atomically.
func createETagKey(dir string) (key []byte, err error) {
	key = make([]byte, ETagKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ETagKeyFile+".tmp-*") // 0600
	if err != nil {
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(key); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	if err = os.Rename(tmpName, filepath.Join(dir, ETagKeyFile)); err != nil {
		return nil, fmt.Errorf("integrity: etag key: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return nil, fmt.Errorf("integrity: etag key: sync dir: %w", err)
	}
	return key, nil
}
