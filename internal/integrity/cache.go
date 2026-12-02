// Package integrity holds the persistent hash cache that backs SHA256SUMS,
// Repr-Digest and `safeftp verify`.
package integrity

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/saddemu/safeftp/internal/fsid"
)

const (
	cacheFileName = "hashes.json"
	maxCacheFile  = 512 << 20 // larger files are treated as corrupt
	shaHexLen     = 64
)

// Entry is one cached hash and the stat identity it was computed for.
type Entry struct {
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	Size    int64  `json:"size"`
	MtimeNS int64  `json:"mtime_ns"`
	SHA256  string `json:"sha256"`
}

func (e Entry) id() fsid.ID {
	return fsid.ID{Dev: e.Dev, Ino: e.Ino, Size: e.Size, MtimeNS: e.MtimeNS}
}

// Cache is a mutex-protected map of section/source/rel keys to entries,
// persisted as JSON in <dir>/hashes.json.
type Cache struct {
	dir string
	log *slog.Logger

	mu      sync.Mutex
	entries map[string]Entry
	gen     uint64 // bumped on every mutation
	saved   uint64 // gen as of the last successful Save

	readOnly bool // OpenCacheReadOnly: never touch the disk while loading

	saveMu sync.Mutex // serialises Save
	rename func(oldpath, newpath string) error
	lstat  func(string) (os.FileInfo, error)
}

// OpenCache loads <dir>/hashes.json. A missing file starts empty. A corrupt
// file (bad JSON, oversized, or containing invalid entries) is logged at warn
// level, moved aside to hashes.json.corrupt-<unix>, and only its valid
// entries are kept. OpenCache fails only on unexpected I/O errors.
func OpenCache(dir string, log *slog.Logger) (*Cache, error) {
	return openCache(dir, log, os.Lstat)
}

// OpenCacheReadOnly loads the cache like OpenCache but never modifies
// anything on disk: a corrupt file is not moved aside (only its valid
// entries are used) and the directory is not created. The returned cache is
// meant to be read; Save would write.
func OpenCacheReadOnly(dir string, log *slog.Logger) (*Cache, error) {
	c, err := openCacheMode(dir, log, os.Lstat, true)
	if c != nil {
		c.gen, c.saved = 0, 0
	}
	return c, err
}

func openCache(dir string, log *slog.Logger, lstat func(string) (os.FileInfo, error)) (*Cache, error) {
	return openCacheMode(dir, log, lstat, false)
}

func openCacheMode(dir string, log *slog.Logger, lstat func(string) (os.FileInfo, error), readOnly bool) (*Cache, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Cache{dir: dir, log: log, entries: map[string]Entry{}, rename: os.Rename, lstat: lstat, readOnly: readOnly}
	path := filepath.Join(dir, cacheFileName)

	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return c, nil
	case err != nil:
		return nil, fmt.Errorf("integrity: stat cache: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return c, c.quarantine(path, "not a regular file")
	}
	if fi.Size() > maxCacheFile {
		return c, c.quarantine(path, "file too large")
	}
	raw, tooBig, notReg, err := readBounded(path)
	switch {
	case err != nil:
		return nil, fmt.Errorf("integrity: read cache: %w", err)
	case notReg:
		return c, c.quarantine(path, "not a regular file")
	case tooBig:
		return c, c.quarantine(path, "file too large")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return c, c.quarantine(path, "invalid JSON")
	}
	bad := 0
	for k, v := range top {
		e, ok := decodeEntry(v)
		if !validKey(k) || !ok {
			bad++
			continue
		}
		c.entries[k] = e
	}
	if bad > 0 {
		if err := c.quarantine(path, fmt.Sprintf("%d invalid entries", bad)); err != nil {
			return c, err
		}
		c.gen++ // the valid remainder must be rewritten
	}
	return c, nil
}

// readBounded reads at most maxCacheFile bytes from a regular file. The
// regular-file check is repeated on the opened descriptor.
func readBounded(path string) (raw []byte, tooBig, notRegular bool, err error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is <cache_dir>/hashes.json, operator-configured
	if err != nil {
		return nil, false, false, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, true, nil
	}
	raw, err = io.ReadAll(io.LimitReader(f, maxCacheFile+1))
	if err != nil {
		return nil, false, false, err
	}
	return raw, len(raw) > maxCacheFile, false, nil
}

// decodeEntry parses one entry strictly: every field must be present and the
// hash must be 64 lowercase hex characters.
func decodeEntry(raw json.RawMessage) (Entry, bool) {
	var p struct {
		Dev     *uint64 `json:"dev"`
		Ino     *uint64 `json:"ino"`
		Size    *int64  `json:"size"`
		MtimeNS *int64  `json:"mtime_ns"`
		SHA256  *string `json:"sha256"`
	}
	if json.Unmarshal(raw, &p) != nil ||
		p.Dev == nil || p.Ino == nil || p.Size == nil || p.MtimeNS == nil || p.SHA256 == nil ||
		!validHex(*p.SHA256) {
		return Entry{}, false
	}
	return Entry{Dev: *p.Dev, Ino: *p.Ino, Size: *p.Size, MtimeNS: *p.MtimeNS, SHA256: *p.SHA256}, true
}

func (c *Cache) quarantine(path, why string) error {
	if c.readOnly {
		c.log.Warn("hash cache corrupt, using only its valid entries", "reason", why)
		return nil
	}
	base := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
	aside := base
	for i := 1; ; i++ {
		_, err := c.lstat(aside)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			// Cannot tell whether the name is free: never overwrite, never loop.
			c.log.Warn("hash cache corrupt, cannot move it aside; starting without it", "reason", why, "err", err)
			return nil
		}
		aside = fmt.Sprintf("%s-%d", base, i)
	}
	c.log.Warn("hash cache corrupt, starting without the bad data", "reason", why, "moved_to", aside)
	if err := os.Rename(path, aside); err != nil {
		return fmt.Errorf("integrity: move corrupt cache aside: %w", err)
	}
	return nil
}

func validKey(k string) bool {
	if k == "" || strings.HasPrefix(k, "/") {
		return false
	}
	for _, seg := range strings.Split(k, "/") {
		if seg == "" || seg == ".." {
			return false
		}
	}
	return true
}

func validHex(s string) bool {
	if len(s) != shaHexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// Lookup returns the cached hash only when dev, ino, size and mtime all
// match id.
func (c *Cache) Lookup(key string, id fsid.ID) (sha string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.entries[key]
	if !found || !e.id().Equal(id) {
		return "", false
	}
	return e.SHA256, true
}

// Get returns the raw entry for key.
func (c *Cache) Get(key string) (Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return e, ok
}

// Put stores e under key. Invalid keys or hashes are ignored.
func (c *Cache) Put(key string, e Entry) {
	if !validKey(key) || !validHex(e.SHA256) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = e
	c.gen++
}

// Delete removes key.
func (c *Cache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; ok {
		delete(c.entries, key)
		c.gen++
	}
}

// Keys returns all keys, sorted.
func (c *Cache) Keys() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]string, 0, len(c.entries))
	for k := range c.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Dirty reports whether there are changes not yet saved.
func (c *Cache) Dirty() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen != c.saved
}

// Save writes the cache atomically: a 0600 temp file in the same directory,
// fsync, rename, then fsync of the directory. It does nothing when nothing
// changed since the last successful save.
func (c *Cache) Save() (err error) {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.Lock()
	if c.gen == c.saved {
		c.mu.Unlock()
		return nil
	}
	gen := c.gen
	data, merr := json.Marshal(c.entries)
	c.mu.Unlock()
	if merr != nil {
		return fmt.Errorf("integrity: marshal cache: %w", merr)
	}

	tmp, err := os.CreateTemp(c.dir, cacheFileName+".tmp-*") // 0600
	if err != nil {
		return fmt.Errorf("integrity: create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("integrity: write temp: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("integrity: sync temp: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("integrity: close temp: %w", err)
	}
	if err = c.rename(tmpName, filepath.Join(c.dir, cacheFileName)); err != nil {
		return fmt.Errorf("integrity: rename cache: %w", err)
	}
	// The new file is in place; from here on a failure must not remove it.
	c.mu.Lock()
	c.saved = gen
	c.mu.Unlock()
	if serr := syncDir(c.dir); serr != nil {
		return fmt.Errorf("integrity: sync dir: %w", serr)
	}
	return nil
}

// syncDir fsyncs a directory so a rename survives power loss. Windows cannot
// open a directory for syncing, so that failure is ignored there; on unix it
// is a real error.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: operator-configured cache dir
	if err != nil {
		if runtime.GOOS == "windows" {
			return nil
		}
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}
