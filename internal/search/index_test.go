package search

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func mkDoc(section, source, rel string) Doc {
	name := rel
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		name = rel[i+1:]
	}
	return Doc{Section: section, Source: source, Rel: rel, Name: name, Size: 1, ModTime: time.Unix(0, 0)}
}

func mustQuery(t testing.TB, raw string) Query {
	t.Helper()
	q, e := ParseQuery(raw)
	if e != "" {
		t.Fatalf("ParseQuery(%q) = %q", raw, e)
	}
	return q
}

func rels(r Result) []string {
	var out []string
	for _, g := range r.Groups {
		for _, h := range g.Hits {
			out = append(out, g.Section+":"+h.Doc.Rel)
		}
	}
	return out
}

func TestSearchAND(t *testing.T) {
	t.Parallel()
	ix := NewIndex([]Doc{
		mkDoc("iso", "a", "iso/linux/debian-12.iso"),
		mkDoc("iso", "a", "iso/linux/ubuntu.iso"),
		mkDoc("media", "b", "media/films/Débora.mkv"),
	}, []string{"iso", "media"})
	if ix.Len() != 3 {
		t.Fatalf("Len = %d", ix.Len())
	}

	r := ix.Search(mustQuery(t, "deb iso"), 200)
	if r.Total != 1 || r.Truncated || !reflect.DeepEqual(rels(r), []string{"iso:iso/linux/debian-12.iso"}) {
		t.Fatalf("deb iso: %+v", r)
	}

	r = ix.Search(mustQuery(t, "debora"), 200)
	if r.Total != 1 {
		t.Fatalf("debora: %+v", r)
	}
	want := []Segment{{"media/films/", false}, {"Débora", true}, {".mkv", false}}
	if got := r.Groups[0].Hits[0].Segments; !reflect.DeepEqual(got, want) {
		t.Fatalf("segments = %#v, want %#v", got, want)
	}

	r = ix.Search(mustQuery(t, "zzz"), 200)
	if r.Total != 0 || r.Truncated || len(r.Groups) != 0 {
		t.Fatalf("zzz: %+v", r)
	}
	if r := ix.Search(Query{}, 200); r.Total != 0 {
		t.Fatalf("empty query matched: %+v", r)
	}
}

func TestSearchRanking(t *testing.T) {
	t.Parallel()
	ix := NewIndex([]Doc{
		mkDoc("zeta", "s", "docs/readme.txt"),
		mkDoc("zeta", "s", "readme/a.txt"),
		mkDoc("zeta", "s", "readme/b.txt"),
		mkDoc("zeta", "s", "z/readme.md"),
		mkDoc("zeta", "r", "docs/readme.txt"),
		mkDoc("alpha", "s", "readme.txt"),
		mkDoc("other", "s", "readme.txt"),
	}, []string{"zeta", "alpha"})
	got := rels(ix.Search(mustQuery(t, "readme"), 200))
	want := []string{
		"zeta:docs/readme.txt", "zeta:docs/readme.txt", "zeta:z/readme.md", // name matches by Rel then Source
		"zeta:readme/a.txt", "zeta:readme/b.txt", // path-only
		"alpha:readme.txt",
		"other:readme.txt", // unknown section last
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %v\nwant    %v", got, want)
	}
	r := ix.Search(mustQuery(t, "readme"), 200)
	if r.Groups[0].Hits[0].Doc.Source != "r" || r.Groups[0].Hits[1].Doc.Source != "s" {
		t.Fatalf("source tiebreak wrong: %+v", r.Groups[0].Hits[:2])
	}
}

func TestSearchCap(t *testing.T) {
	t.Parallel()
	var docs []Doc
	for i := 0; i < 250; i++ {
		docs = append(docs, mkDoc("a", "s", fmt.Sprintf("d/file-%03d.txt", i)))
	}
	r := NewIndex(docs, []string{"a"}).Search(mustQuery(t, "file"), 200)
	n := 0
	for _, g := range r.Groups {
		n += len(g.Hits)
	}
	if r.Total != 250 || !r.Truncated || n != 200 {
		t.Fatalf("Total=%d Truncated=%v hits=%d", r.Total, r.Truncated, n)
	}
	if last := r.Groups[0].Hits[199].Doc.Rel; last != "d/file-199.txt" {
		t.Fatalf("last = %s", last)
	}
	r = NewIndex(docs[:200], []string{"a"}).Search(mustQuery(t, "file"), 200)
	if r.Total != 200 || r.Truncated {
		t.Fatalf("exact limit: %+v", r.Total)
	}
	if r := NewIndex(docs, []string{"a"}).Search(mustQuery(t, "file"), 0); r.Total != 250 || !r.Truncated || len(r.Groups) != 0 {
		t.Fatalf("limit 0: total=%d groups=%d", r.Total, len(r.Groups))
	}
}

func TestSearchNegativeLimit(t *testing.T) {
	t.Parallel()
	docs := []Doc{mkDoc("a", "s", "d/file-1.txt"), mkDoc("a", "s", "d/file-2.txt")}
	ix := NewIndex(docs, []string{"a"})
	// A negative limit behaves as 0: Truncated means Total > clamped limit.
	r := ix.Search(mustQuery(t, "file"), -1)
	if r.Total != 2 || !r.Truncated || len(r.Groups) != 0 {
		t.Fatalf("limit -1 with matches: %+v", r)
	}
	r = ix.Search(mustQuery(t, "zzz"), -1)
	if r.Total != 0 || r.Truncated || len(r.Groups) != 0 {
		t.Fatalf("limit -1 without matches: %+v", r)
	}
}

func TestSearchSpansAcrossSections(t *testing.T) {
	t.Parallel()
	ix := NewIndex([]Doc{
		mkDoc("a", "s", "x/one.txt"),
		mkDoc("b", "s", "x/one.txt"),
		mkDoc("b", "s", "x/two.txt"),
	}, []string{"a", "b"})
	r := ix.Search(mustQuery(t, "txt"), 2)
	if r.Total != 3 || !r.Truncated || len(r.Groups) != 2 || len(r.Groups[0].Hits) != 1 || len(r.Groups[1].Hits) != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestSegmentsRoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		rel, q string
		hits   []string
	}{
		{"ﬁle-ﬁnal.txt", "file", []string{"ﬁle"}},
		{"ﬁle-ﬁnal.txt", "fin", []string{"ﬁn"}},
		{"STRASSE/straße.txt", "strasse", []string{"STRASSE", "straße"}},
		{"STRASSE/straße.txt", "sse", []string{"SSE", "ße"}},
		{"áb.txt", "ab", []string{"áb"}},
		{"😀 smile.txt", "smile", []string{"smile"}},
		{"😀 smile.txt", "😀 sm", []string{"😀", "sm"}},
		{"a\xffb.txt", "b.t", []string{"b.t"}},
		{"İstanbul", "istanbul", []string{"İstanbul"}},
		{"abcabc", "ab bc ca", []string{"abcabc"}},
	}
	for _, c := range cases {
		ix := NewIndex([]Doc{mkDoc("s", "src", c.rel)}, []string{"s"})
		q := mustQuery(t, c.q)
		r := ix.Search(q, 10)
		if r.Total != 1 {
			t.Errorf("%q/%q: total %d", c.rel, c.q, r.Total)
			continue
		}
		var cat strings.Builder
		var hits []string
		for _, s := range r.Groups[0].Hits[0].Segments {
			cat.WriteString(s.Text)
			if !s.Hit {
				continue
			}
			hits = append(hits, s.Text)
			f, _ := Fold(s.Text)
			ok := false
			for _, tok := range q.Tokens {
				if strings.Contains(f, tok) {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%q/%q: hit %q holds no token", c.rel, c.q, s.Text)
			}
		}
		if cat.String() != c.rel {
			t.Errorf("%q/%q: concat %q", c.rel, c.q, cat.String())
		}
		if !reflect.DeepEqual(hits, c.hits) {
			t.Errorf("%q/%q: hits %q, want %q", c.rel, c.q, hits, c.hits)
		}
	}
}

func TestIndexImmutableConcurrent(t *testing.T) {
	t.Parallel()
	var docs []Doc
	for i := 0; i < 500; i++ {
		docs = append(docs, mkDoc("a", "s", fmt.Sprintf("d%d/File-%d.txt", i%7, i)))
	}
	ix := NewIndex(docs, []string{"a"})
	q := mustQuery(t, "file 1") // parsed here: t.Fatalf must not run in a spawned goroutine
	want := ix.Search(q, 200)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if got := ix.Search(q, 200); !reflect.DeepEqual(got, want) {
					t.Error("concurrent result differs")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestBackNilForOneToOneFolds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		rel     string
		wantNil bool
		q       string
		hits    []string
	}{
		{"dir/Archivo-Café.tar.gz", true, "cafe", []string{"Café"}},
		{"dir/Cafe\u0301.txt", false, "cafe", []string{"Cafe"}}, // combining mark folds away
		{"a\xffb.txt", true, "b.t", []string{"b.t"}},
		{"STRASSE/straße.txt", false, "sse", []string{"SSE", "ße"}}, // ß expands
		{"", true, "x", nil},
	}
	for _, c := range cases {
		ix := NewIndex([]Doc{mkDoc("s", "src", c.rel)}, []string{"s"})
		e := ix.entries[0]
		if got := e.back == nil; got != c.wantNil {
			t.Errorf("%q: back nil = %v, want %v", c.rel, got, c.wantNil)
		}
		wantName, _ := Fold(e.doc.Name)
		if e.foldedName != wantName {
			t.Errorf("%q: foldedName %q, want %q", c.rel, e.foldedName, wantName)
		}
		if c.rel == "" {
			continue
		}
		r := ix.Search(mustQuery(t, c.q), 10)
		if r.Total != 1 {
			t.Fatalf("%q/%q: total %d", c.rel, c.q, r.Total)
		}
		var hits []string
		for _, s := range r.Groups[0].Hits[0].Segments {
			if s.Hit {
				hits = append(hits, s.Text)
			}
		}
		if !reflect.DeepEqual(hits, c.hits) {
			t.Errorf("%q/%q: hits %q, want %q", c.rel, c.q, hits, c.hits)
		}
	}
}

// searchReference is the original implementation: collect every match, sort
// them all, truncate, then group by section.
func searchReference(ix *Index, q Query, limit int) Result {
	if len(q.Tokens) == 0 {
		return Result{}
	}
	var ms []match
	for i := range ix.entries {
		e := &ix.entries[i]
		if containsAll(e.foldedRel, q.Tokens) {
			ms = append(ms, match{e, containsAll(e.foldedName, q.Tokens)})
		}
	}
	sort.Slice(ms, func(i, j int) bool {
		a, b := ms[i], ms[j]
		switch {
		case a.e.rank != b.e.rank:
			return a.e.rank < b.e.rank
		case a.e.doc.Section != b.e.doc.Section:
			return a.e.doc.Section < b.e.doc.Section
		case a.nameMatch != b.nameMatch:
			return a.nameMatch
		case a.e.doc.Rel != b.e.doc.Rel:
			return a.e.doc.Rel < b.e.doc.Rel
		}
		return a.e.doc.Source < b.e.doc.Source
	})
	if limit < 0 {
		limit = 0
	}
	res := Result{Total: len(ms), Truncated: len(ms) > limit}
	if len(ms) > limit {
		ms = ms[:limit]
	}
	for _, m := range ms {
		h := Hit{Doc: m.e.doc, Segments: segments(m.e, q.Tokens)}
		if n := len(res.Groups); n > 0 && res.Groups[n-1].Section == m.e.doc.Section {
			res.Groups[n-1].Hits = append(res.Groups[n-1].Hits, h)
			continue
		}
		res.Groups = append(res.Groups, Group{Section: m.e.doc.Section, Hits: []Hit{h}})
	}
	return res
}

func TestSearchMatchesReference(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(7, 11)) //nolint:gosec // deterministic test data, not security
	words := []string{"alpha", "beta", "gamma", "delta", "Café", "ISO", "linux", "debian", "x", "doc"}
	sections := []string{"iso", "media", "docs", "zeta", "other"}
	sources := []string{"s1", "s2", "s3"}
	docs := make([]Doc, 5000)
	for i := range docs {
		// Few distinct names and sources so duplicates (same Rel, different
		// Source or Section) are common.
		rel := words[rng.IntN(len(words))] + "/" + words[rng.IntN(len(words))] + "-" + fmt.Sprint(rng.IntN(40))
		if rng.IntN(3) == 0 {
			rel = words[rng.IntN(len(words))] + "-" + fmt.Sprint(rng.IntN(40)) + ".bin"
		}
		docs[i] = mkDoc(sections[rng.IntN(len(sections))], sources[rng.IntN(len(sources))], rel)
	}
	// "zeta" and "other" are left out of the order: they sort after, by name.
	ix := NewIndex(docs, []string{"iso", "media", "docs"})
	frags := []string{"a", "al", "be", "ga", "caf", "iso", "lin", "deb", "x", "doc", "-1", "/", ".bin", "4"}
	for range 300 {
		n := 1 + rng.IntN(3)
		toks := make([]string, n)
		for i := range toks {
			toks[i] = frags[rng.IntN(len(frags))]
		}
		q := Query{Raw: strings.Join(toks, " "), Tokens: toks}
		for _, l := range []int{0, 1, 7, 200} {
			got, want := ix.Search(q, l), searchReference(ix, q, l)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("query %q limit %d: heap %+v != reference %+v", q.Raw, l, got, want)
			}
		}
	}
}
