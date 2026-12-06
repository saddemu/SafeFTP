package integrity

import (
	"runtime"
	"strconv"
	"testing"
)

// TestHashBufferReused (M-03): hashing many small files must not allocate a
// fresh 1 MiB read buffer per file. With 300 one-byte files the old code
// allocated about 300 MiB, which outruns GOMEMLIMIT during a first hash
// pass of a large tree; the buffer is now reused.
func TestHashBufferReused(t *testing.T) {
	const n = 300
	f := newHFix(t)
	for i := range n {
		f.write("f"+strconv.Itoa(i), []byte{byte(i)})
	}
	h := f.hasher(HasherOptions{})
	// Warm up: one file, so a pooled buffer exists.
	h.Enqueue(job("f0"))
	f.wait(h)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	h2 := f.hasher(HasherOptions{})
	for i := 1; i < n; i++ {
		h2.Enqueue(job("f" + strconv.Itoa(i)))
	}
	f.wait(h2)
	runtime.ReadMemStats(&after)
	perFile := float64(after.TotalAlloc-before.TotalAlloc) / float64(n-1)
	t.Logf("%.0f bytes allocated per hashed file", perFile)
	if perFile > 64<<10 {
		t.Fatalf("%.0f bytes allocated per hashed file, want <= 64 KiB (no 1 MiB buffer per file)", perFile)
	}
	for i := range n {
		if _, ok := f.cache.Get("pub/src/f" + strconv.Itoa(i)); !ok {
			t.Fatalf("f%d not hashed", i)
		}
	}
}
