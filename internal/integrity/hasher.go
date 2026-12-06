package integrity

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/saddemu/safeftp/internal/errkind"
	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/resolve"
)

const (
	hashChunk          = 1 << 20
	defaultCheckpoint  = 1 << 30
	saveEvery          = 30 * time.Second
	maxCheckpointFile  = 64 << 10
	sha256StateMinSize = 12 // magic + trailing 8-byte length
	// racyWindow is how close to the start of a hash a file's mtime or ctime
	// may be before the result is not cached (see finish).
	racyWindow = 2 * time.Second
)

// Job names one file to hash: section/source plus the slash-separated path
// below the source root.
type Job struct{ Section, Source, Rel string }

// Key is the cache key of the job.
func (j Job) Key() string { return j.Section + "/" + j.Source + "/" + j.Rel }

// HasherOptions configures a Hasher.
type HasherOptions struct {
	Workers int
	// MaxBytesPerSec caps throughput; BusyBytesPerSec replaces it while
	// Busy returns true. A rate <= 0 is unlimited.
	MaxBytesPerSec, BusyBytesPerSec int64
	Busy                            func() bool
	// CheckpointEvery is the number of bytes between checkpoints (default 1 GiB).
	CheckpointEvery int64
	// CheckpointDir holds <sha256(key)>.ckpt files. Empty disables checkpoints.
	CheckpointDir string
	// OnDrained, if set, runs (on a worker goroutine) each time the queue
	// drains and the last worker exits, unless the hasher is stopping.
	OnDrained func()

	// Wall is the wall clock used by the racy-clean guard (default
	// time.Now). Tests inject a later clock so freshly written files hash.
	Wall func() time.Time

	// Test seams.
	now        func() time.Time
	sleep      func(context.Context, time.Duration) error
	afterRead  func(key string, off int64) // after each chunk is hashed
	onResume   func(key string, off int64) // a checkpoint was accepted
	beforeOpen func(key string)            // between the Lstat checks and the open
}

// Hasher computes SHA-256 hashes in the background. It owns no goroutine
// while its queue is empty.
type Hasher struct {
	res *resolve.Resolver
	c   *Cache
	o   HasherOptions
	log *slog.Logger
	lim *limiter

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu         sync.Mutex
	queue      []Job
	queued     map[string]bool
	running    map[string]bool
	retried    map[string]bool
	unreadable map[string]bool
	active     int
	stopped    bool
	idle       chan struct{}
	lastSave   time.Time

	beforeCkptRemove func(name string) // test seam, see PruneCheckpoints
}

// NewHasher returns an idle Hasher.
func NewHasher(res *resolve.Resolver, c *Cache, o HasherOptions, log *slog.Logger) *Hasher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if o.Workers < 1 {
		o.Workers = 1
	}
	if o.CheckpointEvery <= 0 {
		o.CheckpointEvery = defaultCheckpoint
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.Wall == nil {
		o.Wall = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &Hasher{
		res: res, c: c, o: o, log: log,
		lim:        newLimiter(o.now, o.sleep),
		ctx:        ctx,
		cancel:     cancel,
		queued:     map[string]bool{},
		running:    map[string]bool{},
		retried:    map[string]bool{},
		unreadable: map[string]bool{},
		idle:       make(chan struct{}),
		lastSave:   o.now(),
	}
	close(h.idle)
	return h
}

// Enqueue adds jobs not already queued or in progress and starts workers
// (up to Workers) only if there is something to do.
func (h *Hasher) Enqueue(jobs ...Job) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped {
		return
	}
	for _, j := range jobs {
		k := j.Key()
		if h.queued[k] || h.running[k] {
			continue
		}
		h.queued[k] = true
		h.queue = append(h.queue, j)
	}
	h.spawnLocked()
}

// spawnLocked starts workers for the queued jobs. Workers exit on an empty
// queue, so every active worker is busy and each new job needs a new one.
func (h *Hasher) spawnLocked() {
	if len(h.queue) == 0 {
		return
	}
	if h.active == 0 {
		h.idle = make(chan struct{})
	}
	for n := len(h.queue); n > 0 && h.active < h.o.Workers; n-- {
		h.active++
		h.wg.Add(1)
		go h.worker()
	}
}

// Pending reports whether key is queued or being hashed.
func (h *Hasher) Pending(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.queued[key] || h.running[key]
}

// Unreadable reports whether the last open attempt for key was denied.
func (h *Hasher) Unreadable(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.unreadable[key]
}

// Idle returns a channel that is closed while the queue is empty and no
// worker runs. Enqueueing work re-arms it, so fetch it after Enqueue.
func (h *Hasher) Idle() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.idle
}

// Stop cancels running jobs (each persists a checkpoint), saves the cache and
// waits for the workers until ctx is done.
func (h *Hasher) Stop(ctx context.Context) error {
	h.mu.Lock()
	h.stopped = true
	h.mu.Unlock()
	h.cancel()
	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := h.c.Save(); err != nil {
		return err
	}
	return nil
}

func (h *Hasher) worker() {
	defer h.wg.Done()
	// One read buffer per worker, reused for every file it hashes (M-03): a
	// fresh 1 MiB buffer per file made a first pass over many small files
	// allocate far faster than the GC could collect under GOMEMLIMIT.
	buf := make([]byte, hashChunk)
	for {
		h.mu.Lock()
		if len(h.queue) == 0 || h.ctx.Err() != nil {
			h.mu.Unlock()
			// Drained (or stopping): persist before declaring idle.
			if err := h.c.Save(); err != nil {
				h.log.Warn("hash cache save failed", "err", errkind.Kind(err))
			}
			h.mu.Lock()
			if len(h.queue) > 0 && h.ctx.Err() == nil {
				h.mu.Unlock()
				continue
			}
			h.active--
			drained := h.active == 0
			if drained {
				close(h.idle)
			}
			stopping := h.ctx.Err() != nil
			h.mu.Unlock()
			if drained && !stopping && h.o.OnDrained != nil {
				h.o.OnDrained()
			}
			return
		}
		j := h.queue[0]
		h.queue = h.queue[1:]
		k := j.Key()
		delete(h.queued, k)
		h.running[k] = true
		h.mu.Unlock()

		requeue := h.process(j, buf)

		h.mu.Lock()
		delete(h.running, k)
		switch {
		case requeue && !h.retried[k] && !h.stopped:
			h.retried[k] = true
			h.queued[k] = true
			h.queue = append(h.queue, j)
		case requeue:
			delete(h.retried, k)
			h.log.Warn("file kept changing while hashed, giving up until next scan", "key", k)
		default:
			delete(h.retried, k)
		}
		h.mu.Unlock()
	}
}

func (h *Hasher) setUnreadable(key string, v bool) {
	h.mu.Lock()
	if v {
		h.unreadable[key] = true
	} else {
		delete(h.unreadable, key)
	}
	h.mu.Unlock()
}

// markUnreadable records a denied open or read. The cache entry is dropped
// too: a chmod keeps the mtime, so the old entry would still match the stat
// tuple and the file could be published (SUMS, Repr-Digest) while hidden.
func (h *Hasher) markUnreadable(key string) {
	h.setUnreadable(key, true)
	h.c.Delete(key)
}

func (h *Hasher) rate() int64 {
	if h.o.Busy != nil && h.o.Busy() {
		return h.o.BusyBytesPerSec
	}
	return h.o.MaxBytesPerSec
}

// openable is checkPath with the hasher's resolver and logger.
func (h *Hasher) openable(root *os.Root, key, rel string) (fs.FileInfo, bool) {
	fi, ok, why := checkPath(root, h.res.FollowSymlinks(), rel)
	if why != "" {
		h.log.Debug(why, "key", key)
	}
	return fi, ok
}

// checkPath Lstats every component of rel before anything is opened: a
// non-regular final component (FIFO, device, socket, directory) is skipped,
// and so is any symlink unless follow is set. A missing file is left to the
// open so the cache entry gets deleted (nil info, ok true).
//
// On success it returns the final component's FileInfo (Lstat, or Stat of the
// target when following), which callers compare with the opened file to
// detect a swap between the check and the open. When ok is false, why says
// why the file is skipped.
func checkPath(root *os.Root, follow bool, rel string) (info fs.FileInfo, ok bool, why string) {
	parts := strings.Split(rel, "/")
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		fi, err := root.Lstat(p)
		if err != nil {
			return nil, true, ""
		}
		last := i == len(parts)-1
		if fi.Mode()&fs.ModeSymlink != 0 {
			if follow {
				if !last {
					continue
				}
				if fi, err = root.Stat(p); err != nil {
					return nil, true, ""
				}
			} else {
				return nil, false, "hash: symlink not followed"
			}
		}
		if last {
			if !fi.Mode().IsRegular() {
				return nil, false, "hash: not a regular file"
			}
			return fi, true, ""
		}
	}
	return nil, true, ""
}

// ErrNotRegular reports that a path is a symlink that is not followed, a
// FIFO, a device, a directory, or was swapped for another file.
var ErrNotRegular = errors.New("integrity: not a regular file")

// OpenRegular opens section/source/rel for reading with the hasher's
// safeguards: every component is Lstat-ed (symlinks only when the resolver
// follows them), the open is non-blocking so a FIFO swapped in cannot hang
// it, and the opened descriptor must be a regular file that is still the
// file that was checked. The error wraps fs.ErrNotExist or fs.ErrPermission
// where those apply, and is ErrNotRegular for a skipped file.
func OpenRegular(res *resolve.Resolver, section, source, rel string) (*os.File, error) {
	root, ok := res.Root(section, source)
	if !ok {
		return nil, fs.ErrNotExist
	}
	rel = path.Clean(rel)
	checked, ok, _ := checkPath(root, res.FollowSymlinks(), rel)
	if !ok {
		return nil, ErrNotRegular
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || checked == nil || !os.SameFile(checked, fi) {
		_ = f.Close()
		return nil, ErrNotRegular
	}
	return f, nil
}

// process hashes one file, reading through buf (the worker's buffer). It
// reports whether the job should be re-queued because the file changed
// while it was read.
func (h *Hasher) process(j Job, buf []byte) (requeue bool) {
	key := j.Key()
	root, ok := h.res.Root(j.Section, j.Source)
	if !ok {
		h.log.Debug("hash: unknown source", "key", key)
		return false
	}
	rel := path.Clean(j.Rel)
	checked, ok := h.openable(root, key, rel)
	if !ok {
		return false
	}
	if h.o.beforeOpen != nil {
		h.o.beforeOpen(key)
	}
	// O_NONBLOCK keeps a FIFO swapped in after the Lstat from blocking the
	// worker; the fstat below then rejects it.
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrPermission):
			h.markUnreadable(key)
			h.log.Debug("hash: unreadable file", "key", key)
		case errors.Is(err, fs.ErrNotExist):
			h.setUnreadable(key, false)
			h.c.Delete(key)
			h.removeCheckpoint(key)
		default:
			h.log.Debug("hash: open failed", "key", key, "err", errkind.Kind(err))
		}
		return false
	}
	defer func() { _ = f.Close() }()
	h.setUnreadable(key, false)

	start := h.o.Wall()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		h.log.Debug("hash: not a regular file", "key", key, "err", errkind.Kind(err))
		return false
	}
	// The path must still name the file that was checked: a symlink or FIFO
	// swapped in after the Lstat can resolve to a different regular file.
	if checked == nil || !os.SameFile(checked, fi) {
		h.log.Debug("hash: file replaced between check and open", "key", key)
		return false
	}
	before := fsid.Of(fi)
	// A file that is racy at start never writes checkpoints: a restart would
	// resume with a later start and could cache a torn prefix.
	noCkpt := racy(max(before.MtimeNS, fsid.CtimeNS(fi)), start, start.Add(racyWindow))
	if _, ok := h.c.Lookup(key, before); ok {
		return false
	}

	dig := sha256.New()
	var off int64
	if st, o, ok := h.loadCheckpoint(key, before); ok {
		if _, err := f.Seek(o, io.SeekStart); err == nil {
			dig, off = st, o
			if h.o.onResume != nil {
				h.o.onResume(key, off)
			}
		} else {
			h.log.Warn("checkpoint unusable, starting over", "key", key, "err", errkind.Kind(err))
		}
	}

	var sinceCkpt, lastCkpt int64
	lastCkpt = -1
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			_, _ = dig.Write(buf[:n])
			off += int64(n)
			sinceCkpt += int64(n)
			if h.o.afterRead != nil {
				h.o.afterRead(key, off)
			}
			if sinceCkpt >= h.o.CheckpointEvery && !noCkpt {
				h.saveCheckpoint(key, before, off, dig)
				lastCkpt, sinceCkpt = off, 0
			}
			if err := h.lim.wait(h.ctx, int64(n), h.rate()); err != nil {
				break
			}
		}
		if errors.Is(rerr, io.EOF) {
			return h.finish(f, key, before, off, dig, start)
		}
		if rerr != nil {
			if errors.Is(rerr, fs.ErrPermission) {
				h.markUnreadable(key)
			}
			h.log.Debug("hash: read failed", "key", key, "err", errkind.Kind(rerr))
			return false
		}
		if h.ctx.Err() != nil {
			break
		}
	}
	// Stopping: keep what was hashed so far.
	if off > 0 && off != lastCkpt && !noCkpt {
		h.saveCheckpoint(key, before, off, dig)
	}
	return false
}

// racy reports whether newest (ns) lies in [start-racyWindow, hi].
func racy(newest int64, start, hi time.Time) bool {
	return newest >= start.Add(-racyWindow).UnixNano() && newest <= hi.UnixNano()
}

func (h *Hasher) finish(f *os.File, key string, before fsid.ID, read int64, dig hash.Hash, start time.Time) bool {
	fi, err := f.Stat()
	if err != nil {
		h.log.Debug("hash: fstat after read failed", "key", key, "err", errkind.Kind(err))
		return false
	}
	after := fsid.Of(fi)
	if !after.Equal(before) || read != before.Size {
		h.log.Warn("file changed during hash", "key", key, "before_size", before.Size, "after_size", after.Size, "before_mtime_ns", before.MtimeNS, "after_mtime_ns", after.MtimeNS, "read", read)
		h.removeCheckpoint(key)
		return true
	}
	// Racy-clean guard: a write that lands in the same timestamp tick as the
	// last stat leaves the 4-tuple unchanged, so a torn read could be cached
	// for good. A file modified (or chmod-ed/renamed: ctime) within racyWindow
	// of the start is left uncached; the next scan's Lookup miss retries it.
	// The window is bounded above too: a timestamp in the future (clock
	// skew, tar/rsync from a fast clock, NFS) can never age out, so such a
	// file is cached normally, with a warning.
	newest := max(before.MtimeNS, fsid.CtimeNS(fi))
	end := h.o.Wall()
	if racy(newest, start, end.Add(racyWindow)) {
		h.log.Debug("racily clean, retry next scan", "key", key)
		h.removeCheckpoint(key)
		return false
	}
	if newest > end.Add(racyWindow).UnixNano() {
		h.log.Warn("timestamp in the future", "key", key, "skew", time.Duration(newest-end.UnixNano()).String())
	}
	if old, had := h.c.Get(key); had && !old.id().Equal(before) {
		h.log.Warn("file changed", "key", key,
			"old_dev", old.Dev, "old_ino", old.Ino, "old_size", old.Size, "old_mtime_ns", old.MtimeNS,
			"new_dev", before.Dev, "new_ino", before.Ino, "new_size", before.Size, "new_mtime_ns", before.MtimeNS)
	}
	h.c.Put(key, Entry{Dev: before.Dev, Ino: before.Ino, Size: before.Size, MtimeNS: before.MtimeNS, SHA256: hex.EncodeToString(dig.Sum(nil))})
	h.removeCheckpoint(key)
	h.maybeSave()
	return false
}

func (h *Hasher) maybeSave() {
	h.mu.Lock()
	now := h.o.now()
	due := now.Sub(h.lastSave) >= saveEvery
	if due {
		h.lastSave = now
	}
	h.mu.Unlock()
	if due {
		if err := h.c.Save(); err != nil {
			h.log.Warn("hash cache save failed", "err", errkind.Kind(err))
		}
	}
}

// checkpoint is the on-disk resume record.
type checkpoint struct {
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	Size    int64  `json:"size"`
	MtimeNS int64  `json:"mtime_ns"`
	Offset  int64  `json:"offset"`
	State   []byte `json:"state"` // base64 in JSON
}

func (h *Hasher) ckptPath(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(h.o.CheckpointDir, hex.EncodeToString(sum[:])+".ckpt")
}

func (h *Hasher) removeCheckpoint(key string) {
	if h.o.CheckpointDir == "" {
		return
	}
	if err := os.Remove(h.ckptPath(key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		h.log.Warn("checkpoint remove failed", "key", key, "err", errkind.Kind(err))
	}
}

func (h *Hasher) saveCheckpoint(key string, id fsid.ID, off int64, dig hash.Hash) {
	if h.o.CheckpointDir == "" {
		return
	}
	m, ok := dig.(encoding.BinaryMarshaler)
	if !ok {
		return
	}
	state, err := m.MarshalBinary()
	if err != nil {
		h.log.Warn("checkpoint marshal failed", "key", key, "err", errkind.Kind(err))
		return
	}
	if err := h.writeCheckpoint(key, checkpoint{Dev: id.Dev, Ino: id.Ino, Size: id.Size, MtimeNS: id.MtimeNS, Offset: off, State: state}); err != nil {
		h.log.Warn("checkpoint write failed", "key", key, "err", errkind.Kind(err))
	}
}

func (h *Hasher) writeCheckpoint(key string, cp checkpoint) (err error) {
	data, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(h.o.CheckpointDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(h.o.CheckpointDir, "ckpt-*.tmp") // 0600
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(name)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, h.ckptPath(key)); err != nil {
		return err
	}
	return syncDir(h.o.CheckpointDir)
}

// loadCheckpoint returns a resumable digest only for a well-formed checkpoint
// of exactly this file state whose digest has hashed exactly offset bytes.
// Anything else is warned about and discarded.
func (h *Hasher) loadCheckpoint(key string, id fsid.ID) (hash.Hash, int64, bool) {
	if h.o.CheckpointDir == "" {
		return nil, 0, false
	}
	p := h.ckptPath(key)
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, false
	}
	bad := func(why string) (hash.Hash, int64, bool) {
		h.log.Warn("checkpoint ignored, hashing from the start", "key", key, "reason", why)
		h.removeCheckpoint(key)
		return nil, 0, false
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxCheckpointFile {
		return bad("unusable file")
	}
	f, err := os.Open(p) //nolint:gosec // G304: <cache_dir>/checkpoints/<hex>.ckpt
	if err != nil {
		return bad("unreadable")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointFile+1))
	_ = f.Close()
	if err != nil || len(raw) > maxCheckpointFile {
		return bad("unreadable")
	}
	var cp checkpoint
	if json.Unmarshal(raw, &cp) != nil {
		return bad("parse error")
	}
	if !(fsid.ID{Dev: cp.Dev, Ino: cp.Ino, Size: cp.Size, MtimeNS: cp.MtimeNS}).Equal(id) {
		return bad("file state differs")
	}
	if cp.Offset <= 0 || cp.Offset > id.Size {
		return bad("offset out of range")
	}
	if len(cp.State) < sha256StateMinSize ||
		binary.BigEndian.Uint64(cp.State[len(cp.State)-8:]) != uint64(cp.Offset) {
		return bad("state does not match offset")
	}
	d := sha256.New()
	u, ok := d.(encoding.BinaryUnmarshaler)
	if !ok || u.UnmarshalBinary(cp.State) != nil {
		return bad("state does not parse")
	}
	return d, cp.Offset, true
}
