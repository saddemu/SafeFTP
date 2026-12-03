package integrity

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"
)

func touch(t *testing.T, p string, age time.Duration, now time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mt := now.Add(-age)
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, de := range des {
		out = append(out, de.Name())
	}
	sort.Strings(out)
	return out
}

func TestHousekeepStaleTemp(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	touch(t, filepath.Join(dir, "hashes.json.tmp-old"), 61*time.Minute, now)
	touch(t, filepath.Join(dir, "hashes.json.tmp-new"), 59*time.Minute, now)
	touch(t, filepath.Join(dir, "hashes.json"), 5*time.Hour, now)
	touch(t, filepath.Join(dir, ".lock"), 5*time.Hour, now)
	HousekeepCacheDir(dir, now, nil)
	want := []string{".lock", "hashes.json", "hashes.json.tmp-new"}
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestHousekeepCorruptKeepsNewestFive(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for _, n := range []string{
		"hashes.json.corrupt-100", "hashes.json.corrupt-200", "hashes.json.corrupt-300",
		"hashes.json.corrupt-300-1", "hashes.json.corrupt-400", "hashes.json.corrupt-500",
		"hashes.json.corrupt-1000", "hashes.json.corrupt-99",
	} {
		touch(t, filepath.Join(dir, n), time.Hour, now) // same mtime: order comes from the name
	}
	HousekeepCacheDir(dir, now, nil)
	want := []string{
		"hashes.json.corrupt-1000", "hashes.json.corrupt-300-1", "hashes.json.corrupt-400",
		"hashes.json.corrupt-500", "hashes.json.corrupt-300",
	}
	sort.Strings(want)
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestHousekeepCorruptFewerThanFive(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	touch(t, filepath.Join(dir, "hashes.json.corrupt-1"), 0, now)
	HousekeepCacheDir(dir, now, nil)
	if got := names(t, dir); !slices.Equal(got, []string{"hashes.json.corrupt-1"}) {
		t.Fatalf("got %v", got)
	}
}

func ckptName(h *Hasher, key string) string { return filepath.Base(h.ckptPath(key)) }

func TestCleanCheckpointTempsStartup(t *testing.T) {
	f := newHFix(t)
	h := f.hasher(HasherOptions{})
	now := time.Now()
	touch(t, filepath.Join(f.ckpt, "ckpt-123.tmp"), time.Minute, now)
	touch(t, h.ckptPath("pub/src/unknown"), time.Hour, now)
	h.CleanCheckpointTemps(true)
	if got, want := names(t, f.ckpt), []string{ckptName(h, "pub/src/unknown")}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestCleanCheckpointTempsDrainedKeepsCheckpoints(t *testing.T) {
	f := newHFix(t)
	h := f.hasher(HasherOptions{})
	now := time.Now()
	touch(t, h.ckptPath("pub/src/orphan"), time.Hour, now)
	touch(t, filepath.Join(f.ckpt, "ckpt-old.tmp"), 2*time.Hour, now)
	touch(t, filepath.Join(f.ckpt, "ckpt-new.tmp"), time.Minute, now)
	touch(t, filepath.Join(f.ckpt, "README"), 2*time.Hour, now)
	h.CleanCheckpointTemps(false)
	want := []string{ckptName(h, "pub/src/orphan"), "ckpt-new.tmp", "README"}
	sort.Strings(want)
	if got := names(t, f.ckpt); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A drain before the first scan (e.g. after a SUMS 503) must not delete the
// checkpoint of an interrupted hash the scanner has not re-enqueued yet.
func TestDrainBeforeFirstScanKeepsOrphanCheckpoint(t *testing.T) {
	f := newHFix(t)
	f.write("a", []byte("a"))
	drained := make(chan struct{}, 1)
	var h *Hasher
	h = f.hasher(HasherOptions{OnDrained: func() {
		h.CleanCheckpointTemps(false)
		drained <- struct{}{}
	}})
	touch(t, h.ckptPath("pub/src/big"), time.Hour, time.Now())
	h.Enqueue(job("a"))
	select {
	case <-drained:
	case <-time.After(30 * time.Second):
		t.Fatal("no drain")
	}
	if got, want := names(t, f.ckpt), []string{ckptName(h, "pub/src/big")}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPruneCheckpoints(t *testing.T) {
	f := newHFix(t)
	h := f.hasher(HasherOptions{})
	now := time.Now()
	for _, k := range []string{"pub/src/present", "pub/src/orphan", "pub/src/queued"} {
		touch(t, h.ckptPath(k), time.Hour, now)
	}
	touch(t, filepath.Join(f.ckpt, "README"), time.Hour, now)
	h.mu.Lock()
	h.queued["pub/src/queued"] = true
	h.mu.Unlock()
	h.PruneCheckpoints(map[string]struct{}{"pub/src/present": {}})
	want := []string{ckptName(h, "pub/src/present"), ckptName(h, "pub/src/queued"), "README"}
	sort.Strings(want)
	if got := names(t, f.ckpt); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A key enqueued after the directory was listed keeps its checkpoint: the
// queued/running check is repeated right before each removal.
func TestPruneCheckpointsRechecksBeforeRemoval(t *testing.T) {
	f := newHFix(t)
	h := f.hasher(HasherOptions{})
	touch(t, h.ckptPath("pub/src/late"), time.Hour, time.Now())
	h.beforeCkptRemove = func(name string) {
		if name == ckptName(h, "pub/src/late") {
			h.mu.Lock()
			h.queued["pub/src/late"] = true
			h.mu.Unlock()
		}
	}
	h.PruneCheckpoints(map[string]struct{}{})
	if got, want := names(t, f.ckpt), []string{ckptName(h, "pub/src/late")}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPruneUnreadable(t *testing.T) {
	f := newHFix(t)
	h := f.hasher(HasherOptions{})
	h.setUnreadable("pub/src/a", true)
	h.setUnreadable("pub/src/b", true)
	h.PruneUnreadable(map[string]struct{}{"pub/src/a": {}})
	if !h.Unreadable("pub/src/a") || h.Unreadable("pub/src/b") {
		t.Fatalf("a=%v b=%v, want true false", h.Unreadable("pub/src/a"), h.Unreadable("pub/src/b"))
	}
}

func TestOnDrainedAfterQueueEmpties(t *testing.T) {
	f := newHFix(t)
	f.write("a", []byte("a"))
	drained := make(chan struct{}, 4)
	h := f.hasher(HasherOptions{OnDrained: func() { drained <- struct{}{} }})
	h.Enqueue(job("a"))
	select {
	case <-drained:
	case <-time.After(30 * time.Second):
		t.Fatal("OnDrained not called")
	}
	f.wait(h)
	select {
	case <-drained:
		t.Fatal("OnDrained called twice")
	default:
	}
}

func TestOnDrainedNotCalledWhenStopping(t *testing.T) {
	f := newHFix(t)
	f.write("a", []byte("a"))
	called := make(chan struct{}, 1)
	h := f.hasher(HasherOptions{OnDrained: func() { called <- struct{}{} }})
	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.Enqueue(job("a")) // refused after Stop
	select {
	case <-called:
		t.Fatal("OnDrained called after Stop")
	default:
	}
}
