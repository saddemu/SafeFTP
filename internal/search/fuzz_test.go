package search

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzParseQuery(f *testing.F) {
	for _, s := range []string{
		"  ab ", "a", strings.Repeat("é", 100), strings.Repeat("é", 101),
		"a\x00b", "a\nb", "\xff\xfe", "a b c d e f g h i j", ".* [a-z] %_",
		"ÀB  cd", "", "   ", "́́", "ﬁle straße İ",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		q, err := ParseQuery(raw)
		if err != "" {
			return
		}
		if n := len(q.Tokens); n < 1 || n > 8 {
			t.Fatalf("token count %d", n)
		}
		for _, tok := range q.Tokens {
			if tok == "" {
				t.Fatal("empty token")
			}
			for _, r := range tok {
				if unicode.IsSpace(r) || unicode.IsControl(r) {
					t.Fatalf("token %q has space/control rune %U", tok, r)
				}
			}
		}
		if !utf8.ValidString(q.Raw) {
			t.Fatal("invalid raw")
		}
		if n := utf8.RuneCountInString(q.Raw); n < 2 || n > 100 {
			t.Fatalf("raw rune count %d", n)
		}
	})
}

func FuzzFold(f *testing.F) {
	for _, s := range []string{"Àrvore", "straße", "ﬁle", "İ", "Å", "한글", "😀", "é", "\xff", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		folded, back := Fold(s)
		if len(back) != utf8.RuneCountInString(folded) {
			t.Fatalf("len(back)=%d folded runes=%d", len(back), utf8.RuneCountInString(folded))
		}
		n := utf8.RuneCountInString(s)
		prev := 0
		for i, b := range back {
			if b < 0 || b >= n || b < prev {
				t.Fatalf("back[%d]=%d (prev %d, n %d)", i, b, prev, n)
			}
			prev = b
		}
	})
}
