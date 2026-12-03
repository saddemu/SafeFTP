package scanner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/integrity"
	"github.com/saddemu/safeftp/internal/search"
)

type ifix struct {
	t      *testing.T
	src    string
	cdir   string
	cache  *integrity.Cache
	hasher *integrity.Hasher
	sc     *Scanner
	enq    []string // keys enqueued since the last takeEnq
}

// takeEnq returns the keys enqueued since the last call, sorted.
func (f *ifix) takeEnq() []string {
	out := slices.Clone(f.enq)
	f.enq = nil
	slices.Sort(out)
	return out
}

// chmod changes p's mode and waits until its ctime moved (coarse timestamps
// could otherwise hide the change from a ctime gate).
func (f *ifix) chmod(p string, mode os.FileMode) {
	f.t.Helper()
	before := ctimeOf(f.t, p)
	deadline := time.Now().Add(5 * time.Second)
	for toggle := false; ; toggle = !toggle {
		m := mode
		if toggle && mode&0o100 == 0 {
			m |= 0o100 // harmless alternate bit so the inode changes again
		}
		if err := os.Chmod(p, m); err != nil {
			f.t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			f.t.Fatal(err)
		}
		if ctimeOf(f.t, p) != before {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatal("ctime did not move")
		}
		time.Sleep(5 * time.Millisecond) // timestamp granularity, not synchronisation
	}
}

func ctimeOf(t *testing.T, p string) int64 {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fsid.CtimeNS(fi)
}

func newIFix(t *testing.T) *ifix {
	t.Helper()
	return newIFixOpts(t, integrity.HasherOptions{})
}

func newIFixOpts(t *testing.T, ho integrity.HasherOptions) *ifix {
	t.Helper()
	return newIFixFull(t, ho, false)
}

func newIFixFollow(t *testing.T) *ifix {
	t.Helper()
	return newIFixFull(t, integrity.HasherOptions{}, true)
}

func newIFixFull(t *testing.T, ho integrity.HasherOptions, follow bool) *ifix {
	t.Helper()
	f := &ifix{t: t, src: t.TempDir(), cdir: t.TempDir()}
	res := newResolver(t, follow, f.src)
	var err error
	if f.cache, err = integrity.OpenCache(f.cdir, quiet()); err != nil {
		t.Fatal(err)
	}
	if ho.Wall == nil {
		// Freshly written files must not look racily clean.
		ho.Wall = func() time.Time { return time.Now().Add(24 * time.Hour) }
	}
	f.hasher = integrity.NewHasher(res, f.cache, ho, quiet())
	t.Cleanup(func() { _ = f.hasher.Stop(t.Context()) })
	f.sc = New(res, time.Hour, quiet(), Options{Hasher: f.hasher, Cache: f.cache})
	f.sc.onEnqueue = func(jobs []integrity.Job) {
		for _, j := range jobs {
			f.enq = append(f.enq, j.Key())
		}
	}
	return f
}

// scan runs one scan, waits for the hasher to drain what it enqueued and
// returns the published index.
func (f *ifix) scan() *search.Index {
	f.t.Helper()
	ix, err := f.sc.ScanOnce(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	select {
	case <-f.hasher.Idle():
	case <-time.After(10 * time.Second):
		f.t.Fatal("hasher did not go idle")
	}
	return ix
}

func (f *ifix) names(ix *search.Index) []string {
	f.t.Helper()
	var out []string
	for _, g := range ix.Search(search.Query{Raw: "txt", Tokens: []string{"txt"}}, 100).Groups {
		for _, h := range g.Hits {
			out = append(out, h.Doc.Rel)
		}
	}
	slices.Sort(out)
	return out
}

func TestScannerEnqueuesAndPrunes(t *testing.T) {
	f := newIFix(t)
	write(t, filepath.Join(f.src, "a.txt"), "aaa")
	write(t, filepath.Join(f.src, "b.txt"), "bbb")
	f.scan()
	if got, want := f.cache.Keys(), []string{"iso/s0/a.txt", "iso/s0/b.txt"}; !slices.Equal(got, want) {
		t.Fatalf("keys after first scan = %v, want %v", got, want)
	}
	if got, want := f.takeEnq(), []string{"iso/s0/a.txt", "iso/s0/b.txt"}; !slices.Equal(got, want) {
		t.Fatalf("first scan enqueued %v, want %v", got, want)
	}
	f.scan() // second scan: the first one recorded the ctimes
	f.takeEnq()
	// Unchanged, hashed files are not enqueued again.
	f.scan()
	if got := f.takeEnq(); len(got) != 0 {
		t.Fatalf("unchanged files re-enqueued: %v", got)
	}

	if err := os.Remove(filepath.Join(f.src, "b.txt")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(f.src, "c.txt"), "ccc")
	f.scan()
	if got, want := f.takeEnq(), []string{"iso/s0/c.txt"}; !slices.Equal(got, want) {
		t.Fatalf("enqueued after add+delete = %v, want only the new file %v", got, want)
	}
	if got, want := f.cache.Keys(), []string{"iso/s0/a.txt", "iso/s0/c.txt"}; !slices.Equal(got, want) {
		t.Fatalf("keys after prune = %v, want %v", got, want)
	}
	if f.cache.Dirty() {
		t.Fatal("cache not saved after a prune")
	}
	re, err := integrity.OpenCache(f.cdir, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := re.Keys(), []string{"iso/s0/a.txt", "iso/s0/c.txt"}; !slices.Equal(got, want) {
		t.Fatalf("persisted keys = %v, want %v", got, want)
	}
}

func TestScannerNoPruneWhenTruncated(t *testing.T) {
	f := newIFix(t)
	write(t, filepath.Join(f.src, "a.txt"), "a")
	write(t, filepath.Join(f.src, "b.txt"), "b")
	f.scan()
	f.sc.maxFiles = 1
	f.scan()
	if got := len(f.cache.Keys()); got != 2 {
		t.Fatalf("a truncated scan pruned the cache: %v", f.cache.Keys())
	}
}

func TestScannerUnreadableHiddenAndRestored(t *testing.T) {
	f := newIFix(t)
	write(t, filepath.Join(f.src, "keep.txt"), "k")
	p := filepath.Join(f.src, "secret.txt")
	write(t, p, "s")
	if got := f.names(f.scan()); !slices.Equal(got, []string{"keep.txt", "secret.txt"}) {
		t.Fatalf("first scan = %v", got)
	}
	// Already hashed, then chmod 000: the mtime is unchanged.
	f.scan() // records the ctimes
	f.takeEnq()
	f.scan()
	if got := f.takeEnq(); len(got) != 0 {
		t.Fatalf("unchanged files enqueued: %v", got)
	}
	f.chmod(p, 0)
	if fh, err := os.Open(p); err == nil {
		_ = fh.Close()
		t.Skip("file stays readable (root?)")
	}
	// This scan's index is built before the hasher notices; the next one hides it.
	f.scan()
	if got, want := f.takeEnq(), []string{"iso/s0/secret.txt"}; !slices.Equal(got, want) {
		t.Fatalf("chmod 000 enqueued %v, want %v (ctime changed)", got, want)
	}
	if !f.hasher.Unreadable("iso/s0/secret.txt") {
		t.Fatal("hasher did not mark the file unreadable")
	}
	if _, ok := f.cache.Get("iso/s0/secret.txt"); ok {
		t.Fatal("stale cache entry kept for an unreadable file")
	}
	if got := f.names(f.scan()); !slices.Equal(got, []string{"keep.txt"}) {
		t.Fatalf("after chmod 000 = %v, want only keep.txt", got)
	}
	f.takeEnq()
	f.scan() // still unreadable: retried once per rescan (R3)
	if got, want := f.takeEnq(), []string{"iso/s0/secret.txt"}; !slices.Equal(got, want) {
		t.Fatalf("unreadable retry enqueued %v, want %v", got, want)
	}
	f.chmod(p, 0o600)
	f.scan() // the hasher reopens it and clears the mark
	if got, want := f.takeEnq(), []string{"iso/s0/secret.txt"}; !slices.Equal(got, want) {
		t.Fatalf("chmod back enqueued %v, want %v", got, want)
	}
	if got := f.names(f.scan()); !slices.Equal(got, []string{"keep.txt", "secret.txt"}) {
		t.Fatalf("after chmod back = %v", got)
	}
}

func TestScannerPrunesUnreadableMarksOfGoneFiles(t *testing.T) {
	f := newIFix(t)
	write(t, filepath.Join(f.src, "keep.txt"), "k")
	write(t, filepath.Join(f.src, "zz.txt"), "z") // keeps the capped walk truncated
	p := filepath.Join(f.src, "secret.txt")
	write(t, p, "s")
	f.scan()
	f.scan() // records the ctimes
	f.chmod(p, 0)
	if fh, err := os.Open(p); err == nil {
		_ = fh.Close()
		t.Skip("file stays readable (root?)")
	}
	f.scan()
	if !f.hasher.Unreadable("iso/s0/secret.txt") {
		t.Fatal("hasher did not mark the file unreadable")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	f.sc.maxFiles = 1 // incomplete walk: absence is unproven
	f.scan()
	if !f.hasher.Unreadable("iso/s0/secret.txt") {
		t.Fatal("an incomplete walk pruned the mark")
	}
	f.sc.maxFiles = maxFiles
	f.scan()
	if f.hasher.Unreadable("iso/s0/secret.txt") {
		t.Fatal("mark of a vanished file kept after a complete walk")
	}
}

func TestScannerKeepsHashesOfEmptySource(t *testing.T) {
	f := newIFix(t)
	write(t, filepath.Join(f.src, "a.txt"), "a")
	f.scan()
	f.scan()
	// The source empties (unmounted): nothing may be pruned.
	if err := os.Remove(filepath.Join(f.src, "a.txt")); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	f.sc.log = slog.New(slog.NewTextHandler(&logs, nil))
	f.scan()
	f.scan()
	if got, want := f.cache.Keys(), []string{"iso/s0/a.txt"}; !slices.Equal(got, want) {
		t.Fatalf("keys after the source emptied = %v, want %v", got, want)
	}
	if n := strings.Count(logs.String(), "source empty, keeping hashes"); n != 1 {
		t.Fatalf("warn logged %d times, want once: %s", n, logs.String())
	}
	// Remounted: the file is walked again and the kept entry is reused if unchanged.
	write(t, filepath.Join(f.src, "a.txt"), "a")
	f.scan()
	// A source that holds files again prunes normally.
	write(t, filepath.Join(f.src, "b.txt"), "b")
	if err := os.Remove(filepath.Join(f.src, "a.txt")); err != nil {
		t.Fatal(err)
	}
	f.scan()
	if got := f.cache.Keys(); !slices.Equal(got, []string{"iso/s0/b.txt"}) {
		t.Fatalf("keys = %v, want only b.txt", got)
	}
}

// A scan that never completes (here: an unreadable subdirectory) must still
// remember ctimes, or every hashed file is re-checked on every tick.
func TestScannerIncompleteWalkRemembersCtimes(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	f := newIFix(t)
	write(t, filepath.Join(f.src, "a.txt"), "a")
	write(t, filepath.Join(f.src, "locked", "x.txt"), "x")
	locked := filepath.Join(f.src, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) }) //nolint:gosec // directories need the execute bit; lets TempDir clean up
	f.scan()
	if got, want := f.takeEnq(), []string{"iso/s0/a.txt"}; !slices.Equal(got, want) {
		t.Fatalf("first scan enqueued %v, want %v", got, want)
	}
	for i := 2; i <= 3; i++ {
		f.scan()
		if got := f.takeEnq(); len(got) != 0 {
			t.Fatalf("scan %d re-enqueued %v although nothing changed", i, got)
		}
	}
}

// A chmod 000 that lands while the file is being hashed must not be lost:
// the running job opened the file before the chmod and will store an entry,
// so the scanner must not record the new ctime until the job is gone.
func TestScannerChmodDuringHash(t *testing.T) {
	ckpt := filepath.Join(t.TempDir(), "ckpt")
	f := newIFixOpts(t, integrity.HasherOptions{MaxBytesPerSec: miB, CheckpointEvery: miB, CheckpointDir: ckpt})
	data := make([]byte, 3*miB)
	for i := range data {
		data[i] = byte(i * 7)
	}
	p := filepath.Join(f.src, "big.txt")
	write(t, p, string(data))
	if _, err := f.sc.ScanOnce(t.Context()); err != nil { // starts the throttled job
		t.Fatal(err)
	}
	// The first checkpoint proves the job has the file open.
	deadline := time.Now().Add(20 * time.Second)
	for {
		ents, _ := os.ReadDir(ckpt)
		if len(ents) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no checkpoint: job never started")
		}
		time.Sleep(10 * time.Millisecond) // bounded poll for a file on disk
	}
	f.chmod(p, 0)
	if fh, err := os.Open(p); err == nil {
		_ = fh.Close()
		t.Skip("file stays readable (root?)")
	}
	f.scan()       // job still running: the ctime must stay unrecorded; waits for the job
	f.scan()       // entry stored for the old state: unseen, so rechecked, EACCES
	ix := f.scan() // index rebuilt without the file
	if !f.hasher.Unreadable("iso/s0/big.txt") {
		t.Fatal("chmod 000 during hashing was lost: file never marked unreadable")
	}
	if got := f.names(ix); len(got) != 0 {
		t.Fatalf("unreadable file still indexed: %v", got)
	}
}

const miB = 1 << 20

func TestScannerRacyFileCachedOnLaterScan(t *testing.T) {
	var offset atomic.Int64 // wall clock offset from now, in ns
	wall := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	f := newIFixOpts(t, integrity.HasherOptions{Wall: wall})
	p := filepath.Join(f.src, "a.txt")
	write(t, p, "aaa")
	// mtime and ctime are "now", so the file is racy at a real-time start.
	offset.Store(0)
	f.scan()
	if got := f.cache.Keys(); len(got) != 0 {
		t.Fatalf("racy file cached: %v", got)
	}
	offset.Store(int64(time.Hour)) // the file has aged past the window
	f.scan()
	if got, want := f.cache.Keys(), []string{"iso/s0/a.txt"}; !slices.Equal(got, want) {
		t.Fatalf("keys after the clock advanced = %v, want %v", got, want)
	}
}

func ckptFile(dir, key string) string {
	s := sha256.Sum256([]byte(key))
	return filepath.Join(dir, hex.EncodeToString(s[:])+".ckpt")
}

// Orphan checkpoints go only after a complete walk, and only for keys the
// walk did not see.
func TestScannerPrunesOrphanCheckpoints(t *testing.T) {
	ckdir := filepath.Join(t.TempDir(), "checkpoints")
	f := newIFixOpts(t, integrity.HasherOptions{CheckpointDir: ckdir})
	write(t, filepath.Join(f.src, "a.txt"), "a")
	write(t, filepath.Join(f.src, "zz.txt"), "z")
	f.scan()
	f.scan() // both files are cached and recorded: a later scan does not rehash them
	if err := os.MkdirAll(ckdir, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan, seen := ckptFile(ckdir, "iso/s0/gone.bin"), ckptFile(ckdir, "iso/s0/a.txt")
	write(t, orphan, "{}")
	write(t, seen, "{}")
	f.sc.maxFiles = 1 // incomplete walk
	f.scan()
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("incomplete walk removed an orphan checkpoint: %v", err)
	}
	f.sc.maxFiles = maxFiles
	f.scan()
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan checkpoint kept after a complete walk: %v", err)
	}
	if _, err := os.Stat(seen); err != nil {
		t.Fatalf("checkpoint of a present key removed: %v", err)
	}
}

// A source that walked empty (unmounted, mount not ready) keeps every
// checkpoint: they are named by sha256(key), so they cannot be told apart
// per source.
func TestScannerKeepsCheckpointsWhileASourceIsEmpty(t *testing.T) {
	ckdir := filepath.Join(t.TempDir(), "checkpoints")
	f := newIFixOpts(t, integrity.HasherOptions{CheckpointDir: ckdir})
	write(t, filepath.Join(f.src, "a.txt"), "a")
	f.scan()
	f.scan()
	if err := os.MkdirAll(ckdir, 0o700); err != nil {
		t.Fatal(err)
	}
	big := ckptFile(ckdir, "iso/s0/big.bin")
	write(t, big, "{}")
	if err := os.Remove(filepath.Join(f.src, "a.txt")); err != nil { // the source now walks empty
		t.Fatal(err)
	}
	f.scan()
	if _, err := os.Stat(big); err != nil {
		t.Fatalf("checkpoint removed while the source was empty: %v", err)
	}
	write(t, filepath.Join(f.src, "b.txt"), "b") // back, with files: pruning resumes
	f.scan()
	if _, err := os.Stat(big); !os.IsNotExist(err) {
		t.Fatalf("orphan checkpoint kept once every source has files: %v", err)
	}
}
