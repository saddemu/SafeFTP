package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrCacheLocked is returned by LockCacheDir when another process holds the
// cache directory lock.
var ErrCacheLocked = errors.New("cache in use by a running server")

const (
	staleTempAge = time.Hour
	keepCorrupt  = 5
)

// HousekeepCacheDir removes hashes.json.tmp-* and etag.key.tmp-* files older
// than an hour (left by a crash mid-write) and all but the 5 newest
// hashes.json.corrupt-* quarantine files. Failures are logged and never fatal.
func HousekeepCacheDir(dir string, now time.Time, log *slog.Logger) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		log.Warn("cache housekeeping: read dir failed", "err", err)
		return
	}
	type corrupt struct {
		name   string
		sec, n int64
	}
	var cs []corrupt
	for _, de := range des {
		name := de.Name()
		switch {
		case strings.HasPrefix(name, "hashes.json.tmp-"), strings.HasPrefix(name, ETagKeyFile+".tmp-"):
			if fi, err := de.Info(); err == nil && fi.Mode().IsRegular() && now.Sub(fi.ModTime()) > staleTempAge {
				remove(dir, name, log)
			}
		case strings.HasPrefix(name, "hashes.json.corrupt-"):
			sec, n := parseCorrupt(strings.TrimPrefix(name, "hashes.json.corrupt-"))
			cs = append(cs, corrupt{name, sec, n})
		}
	}
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].sec != cs[j].sec {
			return cs[i].sec > cs[j].sec
		}
		return cs[i].n > cs[j].n
	})
	for i := keepCorrupt; i < len(cs); i++ {
		remove(dir, cs[i].name, log)
	}
}

// parseCorrupt parses "<unix>[-N]"; unparsable names sort oldest.
func parseCorrupt(s string) (sec, n int64) {
	a, b, _ := strings.Cut(s, "-")
	sec, _ = strconv.ParseInt(a, 10, 64)
	n, _ = strconv.ParseInt(b, 10, 64)
	return sec, n
}

func remove(dir, name string, log *slog.Logger) {
	if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warn("housekeeping: remove failed", "file", name, "err", err)
	}
}

// CleanCheckpointTemps removes ckpt-*.tmp files from the checkpoint
// directory. With startup (no worker can be running) all of them go;
// otherwise (the queue just drained) only those older than an hour. It never
// touches <sha256(key)>.ckpt files: see PruneCheckpoints.
func (h *Hasher) CleanCheckpointTemps(startup bool) {
	dir := h.o.CheckpointDir
	if dir == "" {
		return
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			h.log.Warn("checkpoint housekeeping: read dir failed", "err", err)
		}
		return
	}
	now := h.o.now()
	for _, de := range des {
		name := de.Name()
		if !strings.HasPrefix(name, "ckpt-") || !strings.HasSuffix(name, ".tmp") {
			continue
		}
		if startup {
			remove(dir, name, h.log)
		} else if fi, err := de.Info(); err == nil && now.Sub(fi.ModTime()) > staleTempAge {
			remove(dir, name, h.log)
		}
	}
}

// PruneCheckpoints removes the <sha256(key)>.ckpt files of keys absent from
// present. Call it only with the keys of a complete walk: a checkpoint of a
// file the walk saw (even one not hashed yet) is a resume point and stays.
// Queued or running keys are re-checked under the lock right before each
// removal, so a key enqueued after the listing keeps its checkpoint.
func (h *Hasher) PruneCheckpoints(present map[string]struct{}) {
	dir := h.o.CheckpointDir
	if dir == "" {
		return
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			h.log.Warn("checkpoint housekeeping: read dir failed", "err", err)
		}
		return
	}
	keep := make(map[string]bool, len(present))
	for k := range present {
		s := sha256.Sum256([]byte(k))
		keep[hex.EncodeToString(s[:])+".ckpt"] = true
	}
	for _, de := range des {
		name := de.Name()
		if !strings.HasSuffix(name, ".ckpt") || keep[name] {
			continue
		}
		if h.beforeCkptRemove != nil {
			h.beforeCkptRemove(name)
		}
		h.mu.Lock()
		busy := false
		for _, m := range []map[string]bool{h.queued, h.running} {
			for k := range m {
				if filepath.Base(h.ckptPath(k)) == name {
					busy = true
				}
			}
		}
		if !busy {
			remove(dir, name, h.log)
		}
		h.mu.Unlock()
	}
}

// PruneUnreadable forgets the unreadable marks of keys absent from present.
// Call it with the keys of a complete walk: a file that is gone needs no
// mark.
func (h *Hasher) PruneUnreadable(present map[string]struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.unreadable {
		if _, ok := present[k]; !ok {
			delete(h.unreadable, k)
		}
	}
}
