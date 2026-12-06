package integrity

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/resolve"
)

func benchResolver(b *testing.B, src string) *resolve.Resolver {
	b.Helper()
	res, err := resolve.New([]config.Section{{Name: "pub", Sources: []config.Source{{Name: "src", Path: src}}}}, resolve.Options{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = res.Close() })
	return res
}

// BenchmarkBuildSums1000 builds SHA256SUMS for a directory of 1,000 files
// that are already hashed and cached.
func BenchmarkBuildSums1000(b *testing.B) {
	src := b.TempDir()
	jobs := make([]Job, 1000)
	for i := range jobs {
		name := fmt.Sprintf("file-%04d.bin", i)
		if err := os.WriteFile(filepath.Join(src, name), fmt.Appendf(nil, "content %d", i), 0o600); err != nil {
			b.Fatal(err)
		}
		jobs[i] = job(name)
	}
	res := benchResolver(b, src)
	log, _ := testLogger()
	cache, err := OpenCache(b.TempDir(), log)
	if err != nil {
		b.Fatal(err)
	}
	h := NewHasher(res, cache, HasherOptions{Wall: farFuture}, log)
	b.Cleanup(func() { _ = h.Stop(context.Background()) })
	h.Enqueue(jobs...)
	<-h.Idle()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r, err := BuildSums(b.Context(), res, cache, h, "pub", "src", nil)
		if err != nil {
			b.Fatal(err)
		}
		if !r.Complete || r.Missing != 0 {
			b.Fatalf("incomplete: missing=%d", r.Missing)
		}
	}
}

// BenchmarkHashThroughput hashes one 256 MiB file with the limiter off.
func BenchmarkHashThroughput(b *testing.B) {
	const size = 256 * miB
	src := b.TempDir()
	f, err := os.Create(filepath.Join(src, "big.bin"))
	if err != nil {
		b.Fatal(err)
	}
	chunk := pattern(miB)
	for range size / miB {
		if _, err := f.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	res := benchResolver(b, src)
	log, _ := testLogger()
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		// A fresh hasher and cache per iteration: a cache hit would skip the read.
		b.StopTimer()
		cache, err := OpenCache(b.TempDir(), log)
		if err != nil {
			b.Fatal(err)
		}
		h := NewHasher(res, cache, HasherOptions{Workers: 1, Wall: farFuture}, log)
		b.StartTimer()
		h.Enqueue(job("big.bin"))
		<-h.Idle()
		b.StopTimer()
		_ = h.Stop(context.Background())
		b.StartTimer()
	}
}
