package search

import (
	"container/heap"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Doc is one indexed file. Rel is the slash path relative to its source, with
// Name as its last element.
type Doc struct {
	Section, Source, Rel, Name string
	Size                       int64
	ModTime                    time.Time
}

// Segment is a run of the original Rel text, flagged when it matched.
type Segment struct {
	Text string
	Hit  bool
}

// Hit is a matching doc with its highlight segments; the concatenated Text
// of Segments equals Doc.Rel.
type Hit struct {
	Doc      Doc
	Segments []Segment
}

// Group holds the hits of one section.
type Group struct {
	Section string
	Hits    []Hit
}

// Result is the outcome of a search: Total counts every match, Groups hold at
// most limit hits.
type Result struct {
	Total     int
	Truncated bool
	Groups    []Group
}

type entry struct {
	doc        Doc
	rank       int
	foldedRel  string
	foldedName string
	// back maps folded rune i to its original rune; nil when the fold is 1:1
	// (identity), which is the common case and saves 4 bytes per rune.
	back []int32
}

// Index is an immutable, concurrency-safe search index.
type Index struct {
	entries []entry
}

// NewIndex precomputes folded paths and offset maps. Sections missing from
// sectionOrder sort after the listed ones, alphabetically.
func NewIndex(docs []Doc, sectionOrder []string) *Index {
	rank := make(map[string]int, len(sectionOrder))
	for i, s := range sectionOrder {
		if _, dup := rank[s]; !dup {
			rank[s] = i
		}
	}
	ix := &Index{entries: make([]entry, len(docs))}
	for i, d := range docs {
		r, ok := rank[d.Section]
		if !ok {
			r = len(sectionOrder)
		}
		e := entry{doc: d, rank: r}
		var back []int
		e.foldedRel, back = Fold(d.Rel)
		e.back = compactBack(back, utf8.RuneCountInString(d.Rel))
		// Folding is per rune and "/" folds to itself, so the folded name is
		// the suffix of the folded path after the last "/".
		e.foldedName = e.foldedRel[strings.LastIndexByte(e.foldedRel, '/')+1:]
		ix.entries[i] = e
	}
	return ix
}

// compactBack returns nil when back is the identity map (every original rune
// folds to exactly one rune), otherwise a compact copy.
func compactBack(back []int, runes int) []int32 {
	identity := len(back) == runes
	for i, b := range back {
		if b != i {
			identity = false
			break
		}
	}
	if identity {
		return nil
	}
	out := make([]int32, len(back))
	for i, b := range back {
		out[i] = int32(b) //nolint:gosec // b < rune count of a path, far below 2^31
	}
	return out
}

// Len returns the number of indexed docs.
func (ix *Index) Len() int { return len(ix.entries) }

func containsAll(s string, tokens []string) bool {
	for _, t := range tokens {
		if !strings.Contains(s, t) {
			return false
		}
	}
	return true
}

type match struct {
	e         *entry
	nameMatch bool
}

// before reports whether a sorts ahead of b: (section order, section name,
// name match first, Rel, Source). Two distinct matches never tie on all of
// these keys: a path is unique per section, source and Rel.
func before(a, b match) bool {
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
}

// worstHeap is a max-heap under before: the root is the match that sorts
// last among the kept ones, so it is the first to be evicted.
type worstHeap []match

func (h worstHeap) Len() int           { return len(h) }
func (h worstHeap) Less(i, j int) bool { return before(h[j], h[i]) }
func (h worstHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *worstHeap) Push(x any)        { *h = append(*h, x.(match)) }
func (h *worstHeap) Pop() any {
	old := *h
	m := old[len(old)-1]
	*h = old[:len(old)-1]
	return m
}

// Search returns docs whose folded Rel contains every token, ordered by
// (section order, name match first, Rel, Source), capped at limit hits. Only
// the best limit matches are kept (bounded heap), so a broad query over a
// large index does not sort every match.
func (ix *Index) Search(q Query, limit int) Result {
	if len(q.Tokens) == 0 {
		return Result{}
	}
	if limit < 0 {
		limit = 0
	}
	var top worstHeap
	if limit > 0 {
		top = make(worstHeap, 0, min(limit, len(ix.entries)))
	}
	total := 0
	for i := range ix.entries {
		e := &ix.entries[i]
		if !containsAll(e.foldedRel, q.Tokens) {
			continue
		}
		total++
		if limit == 0 {
			continue
		}
		m := match{e, containsAll(e.foldedName, q.Tokens)}
		switch {
		case len(top) < limit:
			heap.Push(&top, m)
		case before(m, top[0]):
			top[0] = m
			heap.Fix(&top, 0)
		}
	}
	sort.Slice(top, func(i, j int) bool { return before(top[i], top[j]) })
	res := Result{Total: total, Truncated: total > limit}
	for _, m := range top {
		h := Hit{Doc: m.e.doc, Segments: segments(m.e, q.Tokens)}
		if n := len(res.Groups); n > 0 && res.Groups[n-1].Section == m.e.doc.Section {
			res.Groups[n-1].Hits = append(res.Groups[n-1].Hits, h)
			continue
		}
		res.Groups = append(res.Groups, Group{Section: m.e.doc.Section, Hits: []Hit{h}})
	}
	return res
}

// segments marks every occurrence of every token in the folded path, maps the
// folded rune ranges back to whole original runes and cuts Rel into runs.
func segments(e *entry, tokens []string) []Segment {
	rel := e.doc.Rel
	marked := make([]bool, utf8.RuneCountInString(rel))
	// runeAt[b] is the folded rune index of the rune starting at byte b.
	runeAt := make([]int, len(e.foldedRel)+1)
	n := 0
	for b := range e.foldedRel {
		runeAt[b] = n
		n++
	}
	runeAt[len(e.foldedRel)] = n
	for _, tok := range tokens {
		tokRunes := utf8.RuneCountInString(tok)
		for from := 0; ; {
			i := strings.Index(e.foldedRel[from:], tok)
			if i < 0 {
				break
			}
			start := from + i
			s := runeAt[start]
			for k := s; k < s+tokRunes; k++ {
				if e.back == nil {
					marked[k] = true
				} else {
					marked[e.back[k]] = true
				}
			}
			_, w := utf8.DecodeRuneInString(e.foldedRel[start:])
			from = start + w
		}
	}
	var segs []Segment
	start, idx := 0, 0
	for b := range rel {
		if idx > 0 && marked[idx] != marked[idx-1] {
			segs = append(segs, Segment{Text: rel[start:b], Hit: marked[idx-1]})
			start = b
		}
		idx++
	}
	if len(rel) > 0 {
		segs = append(segs, Segment{Text: rel[start:], Hit: marked[idx-1]})
	}
	return segs
}
