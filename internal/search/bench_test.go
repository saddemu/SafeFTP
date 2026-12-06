package search

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func genDocs(n int) []Doc {
	docs := make([]Doc, n)
	for i := range docs {
		docs[i] = mkDoc(fmt.Sprintf("sec%d", i%4), "src",
			fmt.Sprintf("dir%d/sub%d/Archivo-%d-Café.tar.gz", i%97, i%13, i))
	}
	return docs
}

func benchSearch(b *testing.B, n int) {
	ix := NewIndex(genDocs(n), []string{"sec0", "sec1", "sec2", "sec3"})
	q := mustQuery(b, "cafe archivo 7")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ix.Search(q, 200)
	}
}

func BenchmarkSearch1000(b *testing.B) { benchSearch(b, 1000) }
func BenchmarkSearch100k(b *testing.B) { benchSearch(b, 100000) }

func BenchmarkNewIndex1000(b *testing.B) {
	docs := genDocs(1000)
	b.ReportAllocs()
	for b.Loop() {
		NewIndex(docs, nil)
	}
}

// BenchmarkIndexMemory reports the heap retained per doc by the index alone,
// path strings included: the baseline is taken before the docs are built and
// the docs slice is dropped before the final reading, so only the index keeps
// the Rel/Name strings alive. 200k docs, ~95-rune paths (ASCII plus composed
// accents, the common case).
func BenchmarkIndexMemory(b *testing.B) {
	const n = 200000
	for b.Loop() {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		docs := make([]Doc, n)
		for i := range docs {
			rel := fmt.Sprintf("dir%05d/sub%03d/Archivo-%d-Café-%s.tar.gz", i%977, i%131, i,
				strings.Repeat("x", 60))
			docs[i] = mkDoc("sec", "src", rel)
		}
		ix := NewIndex(docs, nil)
		docs = nil
		runtime.GC()
		runtime.ReadMemStats(&after)
		b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/n, "retained-B/doc")
		runtime.KeepAlive(ix)
	}
}

// BenchmarkSearchBroad200k is a broad query ("a" matches nearly every doc)
// over 200k docs: the cost is selecting the top 200 of ~all matches.
func BenchmarkSearchBroad200k(b *testing.B) {
	ix := NewIndex(genDocs(200000), []string{"sec0", "sec1", "sec2", "sec3"})
	q := Query{Raw: "a", Tokens: []string{"a"}} // ParseQuery rejects one rune
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ix.Search(q, 200)
	}
}
