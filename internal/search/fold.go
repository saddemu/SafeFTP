// Package search holds the pure foundations of SafeFTP search: Unicode
// folding with an offset map back to the original runes, and literal query
// parsing.
package search

import (
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Fold lowercases and strips accents from s, rune by rune: NFD, drop nonspacing
// marks (Mn), then full case folding. back[i] is the index of the original
// rune that produced folded rune i, so len(back) equals the folded rune count
// and back is non-decreasing. Invalid UTF-8 bytes count as one rune each
// (U+FFFD), matching utf8.RuneCountInString.
func Fold(s string) (folded string, back []int) {
	return foldString(s, true)
}

// foldString is Fold; with fast false even ASCII takes the NFD/Mn/case-fold
// path, which the tests compare against the ASCII shortcut.
func foldString(s string, fast bool) (folded string, back []int) {
	var caser cases.Caser // created lazily: ASCII-only names never need it
	haveCaser := false
	out := make([]byte, 0, len(s))
	back = make([]int, 0, len(s))
	idx := 0
	for i, r := range s {
		if fast && r < utf8.RuneSelf {
			// ASCII has no marks and no expanding folds.
			c := s[i]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
			back = append(back, idx)
			idx++
			continue
		}
		if !haveCaser {
			caser, haveCaser = cases.Fold(), true
		}
		for _, d := range norm.NFD.String(string(r)) {
			if unicode.Is(unicode.Mn, d) {
				continue
			}
			for _, f := range caser.String(string(d)) {
				out = utf8.AppendRune(out, f)
				back = append(back, idx)
			}
		}
		idx++
	}
	return string(out), back
}
