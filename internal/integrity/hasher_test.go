package integrity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/fsid"
	"github.com/saddemu/safeftp/internal/resolve"
)

const miB = 1 << 20

type hfix struct {
	t     *testing.T
	src   string
	ckpt  string
	cache *Cache
	res   *resolve.Resolver
	log   *slog.Logger
	buf   *syncBuf
	cdir  string
}

func newHFix(t *testing.T) *hfix {
	t.Helper()
	f := &hfix{t: t, src: t.TempDir(), cdir: t.TempDir()}
	f.ckpt = filepath.Join(f.cdir, "checkpoints")
	res, err := resolve.New([]config.Section{{Name: "pub", Sources: []config.Source{{Name: "src", Path: f.src}}}}, resolve.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Close() })
	f.res = res
	f.log, f.buf = testLogger()
	f.cache, err = OpenCache(f.cdir, f.log)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *hfix) write(name string, data []byte) string {
	f.t.Helper()
	p := filepath.Join(f.src, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *hfix) hasher(o HasherOptions) *Hasher {
	if o.CheckpointDir == "" {
		o.CheckpointDir = f.ckpt
	}
	if o.Wall == nil {
		o.Wall = farFuture // freshly written files must not look racy
	}
	return NewHasher(f.res, f.cache, o, f.log)
}

// farFuture is a wall clock a day ahead: every file the tests write is
// older than the racy-clean window relative to it.
func farFuture() time.Time { return time.Now().Add(24 * time.Hour) }

func (f *hfix) wait(h *Hasher) {
	f.t.Helper()
	select {
	case <-h.Idle():
	case <-time.After(30 * time.Second):
		f.t.Fatal("hasher did not go idle")
	}
}

func job(rel string) Job { return Job{Section: "pub", Source: "src", Rel: rel} }

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	return b
}

type fakeClock struct {
	mu    sync.Mutex
	t     time.Time
	slept time.Duration
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	c.slept += d
	return nil
}
func (c *fakeClock) total() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.slept }

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

func TestHashMatchesSHA256(t *testing.T) {
	f := newHFix(t)
	files := map[string][]byte{"empty": nil, "one": {0x42}, "big": pattern(3 * miB)}
	h := f.hasher(HasherOptions{})
	for n, d := range files {
		f.write(n, d)
		h.Enqueue(job(n))
	}
	f.wait(h)
	for n, d := range files {
		e, ok := f.cache.Get("pub/src/" + n)
		if !ok || e.SHA256 != sum(d) || e.Size != int64(len(d)) {
			t.Errorf("%s: %+v ok=%v want %s", n, e, ok, sum(d))
		}
	}
	// The drain persisted the cache.
	c2, err := OpenCache(f.cdir, nil)
	if err != nil || len(c2.Keys()) != 3 {
		t.Fatalf("persisted keys=%v err=%v", c2.Keys(), err)
	}
}

func TestHasherIdleNoGoroutines(t *testing.T) {
	f := newHFix(t)
	f.write("a", pattern(2*miB))
	base := runtime.NumGoroutine()
	h := f.hasher(HasherOptions{Workers: 3})
	if runtime.NumGoroutine() != base {
		t.Fatal("NewHasher must not start goroutines")
	}
	select {
	case <-h.Idle():
	default:
		t.Fatal("fresh hasher must be idle")
	}
	h.Enqueue(job("a"))
	f.wait(h)
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n != base {
		t.Fatalf("goroutines = %d, want %d", n, base)
	}
	// Re-armed on enqueue.
	f.write("b", []byte("b"))
	h.Enqueue(job("b"))
	f.wait(h)
}

func TestThrottle(t *testing.T) {
	for _, tc := range []struct {
		name string
		busy bool
		min  time.Duration
	}{{"normal", false, 2 * time.Second}, {"busy", true, 5 * time.Second}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHFix(t)
			f.write("a", pattern(3*miB))
			clk := newClock()
			h := f.hasher(HasherOptions{
				MaxBytesPerSec: miB, BusyBytesPerSec: 512 << 10,
				Busy: func() bool { return tc.busy },
				now:  clk.now, sleep: clk.sleep,
			})
			h.Enqueue(job("a"))
			f.wait(h)
			if got := clk.total(); got < tc.min || got > tc.min+2*time.Second {
				t.Fatalf("slept %v, want >= %v", got, tc.min)
			}
			if _, ok := f.cache.Get("pub/src/a"); !ok {
				t.Fatal("no entry")
			}
		})
	}
}

func TestLimiterBoundedCredit(t *testing.T) {
	clk := newClock()
	l := newLimiter(clk.now, clk.sleep)
	ctx := context.Background()
	_ = l.wait(ctx, miB, miB)
	clk.mu.Lock()
	clk.t = clk.t.Add(time.Hour) // long idle may bank at most limiterCredit
	clk.mu.Unlock()
	before := clk.total()
	_ = l.wait(ctx, 2*miB, miB)
	if got, want := clk.total()-before, 2*time.Second-limiterCredit; got != want {
		t.Fatalf("slept %v after idle, want %v", got, want)
	}
	if err := l.wait(ctx, miB, 0); err != nil || clk.total()-before != 2*time.Second-limiterCredit {
		t.Fatal("rate 0 must be unlimited")
	}
}

func TestCheckpointResume(t *testing.T) {
	f := newHFix(t)
	data := pattern(3*miB + miB/2)
	f.write("big", data)
	key := "pub/src/big"

	h1 := f.hasher(HasherOptions{CheckpointEvery: miB})
	h1.o.afterRead = func(_ string, off int64) {
		if off >= miB {
			h1.cancel() // seam: stop right after the first checkpoint
		}
	}
	h1.Enqueue(job("big"))
	f.wait(h1)
	if err := h1.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.cache.Get(key); ok {
		t.Fatal("interrupted hash must not be cached")
	}
	ck := h1.ckptPath(key)
	st, err := os.Stat(ck)
	if err != nil {
		t.Fatalf("checkpoint missing: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("checkpoint mode %v", st.Mode().Perm())
	}
	if d, _ := os.Stat(f.ckpt); d.Mode().Perm() != 0o700 {
		t.Errorf("checkpoint dir mode %v", d.Mode().Perm())
	}

	var resumed atomic.Int64
	resumed.Store(-1)
	var reads atomic.Int64
	h2 := f.hasher(HasherOptions{CheckpointEvery: miB})
	h2.o.onResume = func(_ string, off int64) { resumed.Store(off) }
	h2.o.afterRead = func(string, int64) { reads.Add(1) }
	h2.Enqueue(job("big"))
	f.wait(h2)
	if got := resumed.Load(); got != miB {
		t.Fatalf("resumed at %d, want %d", got, miB)
	}
	if got := reads.Load(); got != 3 { // 3.5 MiB - 1 MiB = 3 chunks
		t.Errorf("chunks read after resume = %d, want 3", got)
	}
	e, ok := f.cache.Get(key)
	if !ok || e.SHA256 != sum(data) {
		t.Fatalf("entry %+v ok=%v want %s", e, ok, sum(data))
	}
	if _, err := os.Stat(ck); !os.IsNotExist(err) {
		t.Fatalf("checkpoint not deleted: %v", err)
	}
}

func TestCheckpointMismatchIgnored(t *testing.T) {
	data := pattern(3*miB + 5)
	// Build a genuine checkpoint at 1 MiB for a helper.
	mk := func(t *testing.T, f *hfix, mutate func(cp *checkpoint, id fsid.ID)) {
		t.Helper()
		fi, err := os.Stat(filepath.Join(f.src, "big"))
		if err != nil {
			t.Fatal(err)
		}
		id := fsid.Of(fi)
		d := sha256.New()
		d.Write(data[:miB])
		st, _ := d.(interface{ MarshalBinary() ([]byte, error) }).MarshalBinary()
		cp := checkpoint{Dev: id.Dev, Ino: id.Ino, Size: id.Size, MtimeNS: id.MtimeNS, Offset: miB, State: st}
		mutate(&cp, id)
		h := f.hasher(HasherOptions{})
		raw, _ := json.Marshal(cp)
		if err := os.MkdirAll(f.ckpt, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.ckptPath("pub/src/big"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]func(cp *checkpoint, id fsid.ID){
		"tuple mtime": func(cp *checkpoint, _ fsid.ID) { cp.MtimeNS++ },
		"tuple size":  func(cp *checkpoint, _ fsid.ID) { cp.Size++ },
		"tuple ino":   func(cp *checkpoint, _ fsid.ID) { cp.Ino++ },
		"offset > size": func(cp *checkpoint, id fsid.ID) {
			// A self-consistent state that has hashed one byte too many.
			d := sha256.New()
			d.Write(append(append([]byte{}, data...), 0))
			cp.State, _ = d.(interface{ MarshalBinary() ([]byte, error) }).MarshalBinary()
			cp.Offset = id.Size + 1
		},
		"offset zero":  func(cp *checkpoint, _ fsid.ID) { cp.Offset = 0 },
		"state/offset": func(cp *checkpoint, _ fsid.ID) { cp.Offset = 2 * miB },
		"bad state":    func(cp *checkpoint, _ fsid.ID) { cp.State = []byte("garbage-state") },
		"empty state":  func(cp *checkpoint, _ fsid.ID) { cp.State = nil },
	}
	run := func(t *testing.T, f *hfix) {
		var resumed atomic.Bool
		h := f.hasher(HasherOptions{})
		h.o.onResume = func(string, int64) { resumed.Store(true) }
		h.Enqueue(job("big"))
		f.wait(h)
		if resumed.Load() {
			t.Error("untrusted checkpoint was used")
		}
		if e, ok := f.cache.Get("pub/src/big"); !ok || e.SHA256 != sum(data) {
			t.Errorf("entry %+v ok=%v", e, ok)
		}
		if n := strings.Count(f.buf.String(), "checkpoint ignored"); n != 1 {
			t.Errorf("checkpoint warns = %d: %s", n, f.buf.String())
		}
		if !strings.Contains(f.buf.String(), "level=WARN") {
			t.Error("no warn")
		}
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHFix(t)
			f.write("big", data)
			mk(t, f, m)
			run(t, f)
		})
	}
	t.Run("garbage file", func(t *testing.T) {
		f := newHFix(t)
		f.write("big", data)
		mk(t, f, func(*checkpoint, fsid.ID) {})
		h := f.hasher(HasherOptions{})
		if err := os.WriteFile(h.ckptPath("pub/src/big"), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		run(t, f)
	})
	t.Run("oversize file", func(t *testing.T) {
		f := newHFix(t)
		f.write("big", data)
		mk(t, f, func(*checkpoint, fsid.ID) {})
		h := f.hasher(HasherOptions{})
		if err := os.WriteFile(h.ckptPath("pub/src/big"), bytes.Repeat([]byte("x"), maxCheckpointFile+1), 0o600); err != nil {
			t.Fatal(err)
		}
		run(t, f)
	})
}

func TestHashFileChangedDuringRead(t *testing.T) {
	f := newHFix(t)
	old := pattern(3 * miB)
	p := f.write("a", old)
	newData := append(pattern(3*miB), []byte("tail")...)
	var once sync.Once
	h := f.hasher(HasherOptions{})
	h.o.afterRead = func(_ string, off int64) {
		if off != miB {
			return
		}
		once.Do(func() {
			if err := os.WriteFile(p, newData, 0o600); err != nil {
				t.Error(err)
			}
			future := time.Now().Add(time.Hour)
			if err := os.Chtimes(p, future, future); err != nil {
				t.Error(err)
			}
		})
	}
	h.Enqueue(job("a"))
	f.wait(h)
	if n := strings.Count(f.buf.String(), `msg="file changed during hash"`); n != 1 {
		t.Fatalf("changed-during-hash warns = %d: %s", n, f.buf.String())
	}
	e, ok := f.cache.Get("pub/src/a")
	if !ok || e.SHA256 != sum(newData) || e.Size != int64(len(newData)) {
		t.Fatalf("entry %+v ok=%v, want hash of new content", e, ok)
	}
	if e.SHA256 == sum(old) {
		t.Fatal("stale hash published")
	}
}

func TestHashFileKeepsChanging(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", pattern(miB+1))
	var n atomic.Int64
	h := f.hasher(HasherOptions{})
	h.o.afterRead = func(string, int64) {
		i := n.Add(1)
		ts := time.Unix(1_600_000_000+i*10, 0)
		_ = os.Chtimes(p, ts, ts)
	}
	h.Enqueue(job("a"))
	f.wait(h)
	if _, ok := f.cache.Get("pub/src/a"); ok {
		t.Fatal("entry published for a file that never held still")
	}
	if got := strings.Count(f.buf.String(), `msg="file changed during hash"`); got != 2 {
		t.Fatalf("attempts = %d, want exactly 2 (one retry): %s", got, f.buf.String())
	}
	if h.Pending("pub/src/a") {
		t.Fatal("still pending")
	}
}

func TestFileChangedWarn(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", []byte("first"))
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("a"))
	f.wait(h)
	oldE, _ := f.cache.Get("pub/src/a")
	if strings.Contains(f.buf.String(), "file changed") {
		t.Fatal("first hash must not warn")
	}
	if err := os.WriteFile(p, []byte("second!"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := time.Unix(1_500_000_000, 0)
	if err := os.Chtimes(p, ts, ts); err != nil {
		t.Fatal(err)
	}
	h.Enqueue(job("a"))
	f.wait(h)
	log := f.buf.String()
	if n := strings.Count(log, `msg="file changed"`); n != 1 {
		t.Fatalf("warns = %d: %s", n, log)
	}
	for _, want := range []string{
		"level=WARN", "old_size=5", "new_size=7",
		"old_mtime_ns=" + itoa(oldE.MtimeNS), "new_mtime_ns=" + itoa(ts.UnixNano()),
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q: %s", want, log)
		}
	}
	if e, _ := f.cache.Get("pub/src/a"); e.SHA256 != sum([]byte("second!")) {
		t.Fatalf("entry not updated: %+v", e)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix and a non-root user")
	}
	f := newHFix(t)
	p := f.write("secret", []byte("data"))
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	key := "pub/src/secret"
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("secret"))
	f.wait(h)
	if !h.Unreadable(key) {
		t.Fatal("not marked unreadable")
	}
	if _, ok := f.cache.Get(key); ok {
		t.Fatal("entry for unreadable file")
	}
	if h.Pending(key) {
		t.Fatal("unreadable file must not stay queued (no spinning)")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	h.Enqueue(job("secret"))
	f.wait(h)
	if h.Unreadable(key) {
		t.Fatal("still unreadable after chmod")
	}
	if e, ok := f.cache.Get(key); !ok || e.SHA256 != sum([]byte("data")) {
		t.Fatalf("entry %+v ok=%v", e, ok)
	}
}

func TestMissingFileDeletesEntry(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", []byte("x"))
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("a"))
	f.wait(h)
	if _, ok := f.cache.Get("pub/src/a"); !ok {
		t.Fatal("setup")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	h.Enqueue(job("a"))
	f.wait(h)
	if _, ok := f.cache.Get("pub/src/a"); ok {
		t.Fatal("entry for vanished file kept")
	}
	if h.Unreadable("pub/src/a") {
		t.Fatal("vanished file marked unreadable")
	}
}

func TestEscapingRelNeverHashed(t *testing.T) {
	f := newHFix(t)
	outside := filepath.Join(filepath.Dir(f.src), "outside-"+filepath.Base(f.src))
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	h := f.hasher(HasherOptions{})
	h.Enqueue(job("../" + filepath.Base(outside)))
	f.wait(h)
	if len(f.cache.Keys()) != 0 {
		t.Fatalf("hashed a file outside the root: %v", f.cache.Keys())
	}
}

func TestDedupe(t *testing.T) {
	f := newHFix(t)
	f.write("a", pattern(2*miB))
	var reads atomic.Int64
	gate := make(chan struct{})
	var first sync.Once
	h := f.hasher(HasherOptions{})
	h.o.afterRead = func(string, int64) {
		reads.Add(1)
		first.Do(func() { <-gate }) // hold the job in progress
	}
	for i := 0; i < 5; i++ {
		h.Enqueue(job("a"))
	}
	for i := 0; i < 5; i++ { // also while in progress
		h.Enqueue(job("a"))
	}
	if !h.Pending("pub/src/a") {
		t.Fatal("not pending")
	}
	close(gate)
	f.wait(h)
	if got := reads.Load(); got != 2 { // one pass over a 2 MiB file = 2 chunks
		t.Fatalf("chunk reads = %d, want 2 (one hash)", got)
	}
	if h.Pending("pub/src/a") {
		t.Fatal("still pending")
	}
}

func TestStopPersistsAndExits(t *testing.T) {
	f := newHFix(t)
	f.write("big", pattern(4*miB))
	h := f.hasher(HasherOptions{CheckpointEvery: 100 * miB})
	h.o.afterRead = func(_ string, off int64) {
		if off == 2*miB {
			go func() { _ = h.Stop(context.Background()) }()
			for h.ctx.Err() == nil {
				runtime.Gosched()
			}
		}
	}
	h.Enqueue(job("big"))
	f.wait(h)
	if err := h.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.ckptPath("pub/src/big")); err != nil {
		t.Fatalf("in-flight checkpoint not written on stop: %v", err)
	}
	h.Enqueue(job("big")) // after Stop: ignored
	select {
	case <-h.Idle():
	default:
		t.Fatal("stopped hasher must stay idle")
	}
}

func TestPeriodicCheckpointWritten(t *testing.T) {
	f := newHFix(t)
	f.write("big", pattern(3*miB))
	h := f.hasher(HasherOptions{CheckpointEvery: miB})
	var got atomic.Int64
	got.Store(-1)
	h.o.afterRead = func(key string, off int64) {
		if off != 2*miB {
			return
		}
		// The job is still running and was not stopped: only the periodic
		// checkpoint written after the first MiB can be on disk now.
		raw, err := os.ReadFile(h.ckptPath(key))
		if err != nil {
			t.Errorf("no periodic checkpoint after 1 MiB: %v", err)
			return
		}
		var cp checkpoint
		if err := json.Unmarshal(raw, &cp); err != nil {
			t.Error(err)
			return
		}
		got.Store(cp.Offset)
	}
	h.Enqueue(job("big"))
	f.wait(h)
	if got.Load() != miB {
		t.Fatalf("checkpoint offset at 2 MiB = %d, want %d", got.Load(), miB)
	}
}

func TestHashRacilyCleanNotCached(t *testing.T) {
	for _, tc := range []struct {
		name   string
		age    time.Duration // mtime = start - age
		cached bool
	}{
		{"mtime just before start", time.Second, false},
		{"mtime at start", 0, false},
		{"mtime at window edge", racyWindow, false},
		{"mtime older than window", racyWindow + time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHFix(t)
			start := time.Now().Add(time.Hour) // later than the real ctime
			p := f.write("a", []byte("data"))
			mt := start.Add(-tc.age)
			if err := os.Chtimes(p, mt, mt); err != nil {
				t.Fatal(err)
			}
			h := f.hasher(HasherOptions{Wall: func() time.Time { return start }})
			h.Enqueue(job("a"))
			f.wait(h)
			_, ok := f.cache.Get("pub/src/a")
			if ok != tc.cached {
				t.Fatalf("cached = %v, want %v; log: %s", ok, tc.cached, f.buf.String())
			}
			if !tc.cached && !strings.Contains(f.buf.String(), "racily clean, retry next scan") {
				t.Fatalf("no racy-clean debug log: %s", f.buf.String())
			}
			if h.Pending("pub/src/a") {
				t.Fatal("racy file must not be requeued")
			}
		})
	}
}

func TestHashRacilyCleanCtime(t *testing.T) {
	f := newHFix(t)
	p := f.write("a", []byte("data"))
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(p, old, old); err != nil { // mtime old, ctime = now
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fsid.CtimeNS(fi) == 0 {
		t.Skip("no ctime on this platform")
	}
	h := f.hasher(HasherOptions{Wall: time.Now})
	h.Enqueue(job("a"))
	f.wait(h)
	if _, ok := f.cache.Get("pub/src/a"); ok {
		t.Fatal("file with a fresh ctime was cached")
	}
	h2 := f.hasher(HasherOptions{Wall: func() time.Time { return time.Now().Add(time.Hour) }})
	h2.Enqueue(job("a"))
	f.wait(h2)
	if e, ok := f.cache.Get("pub/src/a"); !ok || e.SHA256 != sum([]byte("data")) {
		t.Fatalf("entry %+v ok=%v after the window passed", e, ok)
	}
}

func TestHashFutureTimestampCachedWithWarning(t *testing.T) {
	t.Run("future mtime", func(t *testing.T) {
		f := newHFix(t)
		p := f.write("a", []byte("data"))
		fut := time.Now().Add(48 * time.Hour)
		if err := os.Chtimes(p, fut, fut); err != nil {
			t.Fatal(err)
		}
		h := f.hasher(HasherOptions{Wall: time.Now})
		h.Enqueue(job("a"))
		f.wait(h)
		if e, ok := f.cache.Get("pub/src/a"); !ok || e.SHA256 != sum([]byte("data")) {
			t.Fatalf("entry %+v ok=%v, want cached", e, ok)
		}
		if n := strings.Count(f.buf.String(), `msg="timestamp in the future"`); n != 1 {
			t.Fatalf("future warns = %d: %s", n, f.buf.String())
		}
	})
	t.Run("future ctime", func(t *testing.T) {
		f := newHFix(t)
		p := f.write("a", []byte("data"))
		old := time.Now().Add(-72 * time.Hour)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fsid.CtimeNS(fi) == 0 {
			t.Skip("no ctime on this platform")
		}
		// The clock is a day behind the file's ctime.
		h := f.hasher(HasherOptions{Wall: func() time.Time { return time.Now().Add(-24 * time.Hour) }})
		h.Enqueue(job("a"))
		f.wait(h)
		if _, ok := f.cache.Get("pub/src/a"); !ok {
			t.Fatalf("future ctime file not cached: %s", f.buf.String())
		}
		if !strings.Contains(f.buf.String(), `msg="timestamp in the future"`) {
			t.Fatalf("no future warn: %s", f.buf.String())
		}
	})
}

func TestRacyFileWritesNoCheckpoint(t *testing.T) {
	f := newHFix(t)
	p := f.write("big", pattern(3*miB))
	start := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, start, start); err != nil { // racy relative to start
		t.Fatal(err)
	}
	h := f.hasher(HasherOptions{CheckpointEvery: miB, Wall: func() time.Time { return start }})
	h.o.afterRead = func(_ string, off int64) {
		if off >= miB {
			h.cancel() // stop after the first checkpoint would have been written
		}
	}
	h.Enqueue(job("big"))
	f.wait(h)
	if err := h.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.ckptPath("pub/src/big")); !os.IsNotExist(err) {
		t.Fatalf("checkpoint written for a racy file: %v", err)
	}
}

// Within saveEvery of the last save, completed hashes do not write the cache
// again; once the window has passed, exactly one more write happens.
func TestSaveThrottle(t *testing.T) {
	f := newHFix(t)
	clk := newClock()
	h := f.hasher(HasherOptions{now: clk.now, sleep: clk.sleep})
	saves := 0
	f.cache.rename = func(a, b string) error { saves++; return os.Rename(a, b) }

	f.cache.Put("pub/src/a", entry(shaA))
	h.maybeSave()
	f.cache.Put("pub/src/b", entry(shaB))
	h.maybeSave()
	if saves != 0 {
		t.Fatalf("saves inside the throttle window = %d, want 0", saves)
	}
	if err := clk.sleep(context.Background(), saveEvery); err != nil {
		t.Fatal(err)
	}
	h.maybeSave()
	f.cache.Put("pub/src/c", entry(shaA))
	h.maybeSave() // same instant as the save just made
	if saves != 1 {
		t.Fatalf("saves after the window = %d, want 1", saves)
	}
}

// Stop gives up at its context deadline when a worker cannot be interrupted.
func TestStopReturnsWhenWorkerBlocked(t *testing.T) {
	f := newHFix(t)
	f.write("big", pattern(2*miB))
	h := f.hasher(HasherOptions{CheckpointEvery: 100 * miB})
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h.o.afterRead = func(_ string, _ int64) {
		once.Do(func() { close(entered) })
		<-release
	}
	t.Cleanup(func() {
		close(release)
		f.wait(h)
	})
	h.Enqueue(job("big"))
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("worker never started")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := h.Stop(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Stop took %v with a 100ms timeout", d)
	}
}
