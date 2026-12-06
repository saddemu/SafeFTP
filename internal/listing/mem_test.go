package listing

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// listAllocPerEntry returns the bytes List allocates per directory entry for
// page 1 (pageSize entries) of a directory of n files with mixed-case names.
func listAllocPerEntry(t *testing.T, n, pageSize int) float64 {
	t.Helper()
	f := newFixture(t, false)
	dir := filepath.Join(f.src, "bulk")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("Release-%05d.ISO", n-i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tg := f.target(t, "/iso/linux/bulk/")
	skip := func(_, _, _ string) bool { return false }
	if _, err := List(context.Background(), f.res, tg, 1, pageSize, "s", skip); err != nil {
		t.Fatal(err)
	}
	const runs = 5
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range runs {
		p, err := List(context.Background(), f.res, tg, 1, pageSize, "s", skip)
		if err != nil || p.Total != n || len(p.Entries) != pageSize {
			t.Fatalf("total %d entries %d err %v", p.Total, len(p.Entries), err)
		}
	}
	runtime.ReadMemStats(&after)
	return float64(after.TotalAlloc-before.TotalAlloc) / runs / float64(n)
}

// listLivePerEntry returns the live heap per directory entry at the moment
// the last file has been read (the peak, before the sort): skip runs for
// every file, and on the n-th call it forces a GC and reads HeapAlloc.
func listLivePerEntry(t *testing.T, n int) float64 {
	t.Helper()
	f := newFixture(t, false)
	dir := filepath.Join(f.src, "bulk")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("Release-%05d.ISO", n-i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tg := f.target(t, "/iso/linux/bulk/")
	var base, peak runtime.MemStats
	calls := 0
	skip := func(_, _, _ string) bool {
		if calls++; calls == n {
			runtime.GC()
			runtime.ReadMemStats(&peak)
		}
		return false
	}
	runtime.GC()
	runtime.ReadMemStats(&base)
	if p, err := List(context.Background(), f.res, tg, 1, 100, "s", skip); err != nil || p.Total != n {
		t.Fatalf("total %d err %v", p.Total, err)
	}
	return (float64(peak.HeapAlloc) - float64(base.HeapAlloc)) / float64(n)
}

// TestListLiveMemoryPerEntry (M-02): while a listing has read the whole
// directory, it holds a compact record per entry, not a DirEntry and a
// FileInfo per entry. This is the term that multiplies with the number of
// concurrent listings. Measured (darwin/arm64, 4,000 entries): 126 B now,
// 364 B before.
func TestListLiveMemoryPerEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("creates 4,000 files")
	}
	got := listLivePerEntry(t, 4000)
	t.Logf("List holds %.0f B per directory entry", got)
	if got > 200 {
		t.Fatalf("List holds %.0f B per directory entry, want <= 200", got)
	}
}

// TestListMemoryPerEntry (M-02): a listing reads the whole directory to
// count and sort it; it lowers each name once (not in every comparison) and
// folds ASCII names without the Unicode transformers, so the garbage per
// entry stays bounded. Measured (darwin/arm64, 4,000 entries): 687 B now,
// 1,430 B before; most of the rest is the FileInfo that ReadDir allocates
// for every entry of a directory opened through an os.Root.
func TestListMemoryPerEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("creates 4,000 files")
	}
	got := listAllocPerEntry(t, 4000, 100)
	t.Logf("List allocates %.0f B per directory entry", got)
	if got > 900 {
		t.Fatalf("List allocates %.0f B per directory entry, want <= 900", got)
	}
}
