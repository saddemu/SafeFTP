package search

import (
	"reflect"
	"testing"
	"unicode/utf8"
)

func TestFold(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
		back []int
	}{
		{"Àrvore", "arvore", []int{0, 1, 2, 3, 4, 5}},
		{"ﬁle", "file", []int{0, 0, 1, 2}},
		{"é", "e", []int{0}},
		{"éx", "ex", []int{0, 2}},
		{"", "", []int{}},
	}
	for _, c := range cases {
		got, back := Fold(c.in)
		if got != c.want {
			t.Errorf("Fold(%q) = %q, want %q", c.in, got, c.want)
		}
		if !reflect.DeepEqual(back, c.back) {
			t.Errorf("Fold(%q) back = %v, want %v", c.in, back, c.back)
		}
	}

	a, _ := Fold("STRASSE")
	b, _ := Fold("straße")
	if a != b || a != "strasse" {
		t.Errorf("STRASSE/straße folded to %q and %q", a, b)
	}

	got, back := Fold("İ")
	if got != "i" || !reflect.DeepEqual(back, []int{0}) {
		t.Errorf("Fold(İ) = %q %v", got, back)
	}
}

func TestFoldOffsets(t *testing.T) {
	t.Parallel()
	inputs := []string{
		"Àrvore", "straße", "ﬁle", "İstanbul", "Å", "é̂x",
		"한글", "😀a", "👨‍👩‍👧", "ǅ", "ŉ", "\xffa",
	}
	for _, in := range inputs {
		folded, back := Fold(in)
		if len(back) != utf8.RuneCountInString(folded) {
			t.Errorf("%q: len(back)=%d, folded runes=%d", in, len(back), utf8.RuneCountInString(folded))
		}
		n := utf8.RuneCountInString(in)
		prev := 0
		for i, b := range back {
			if b < 0 || b >= n {
				t.Errorf("%q: back[%d]=%d out of [0,%d)", in, i, b, n)
			}
			if b < prev {
				t.Errorf("%q: back[%d]=%d decreases from %d", in, i, b, prev)
			}
			prev = b
		}
	}
}

func TestFoldExpansionBack(t *testing.T) {
	t.Parallel()
	got, back := Fold("straße")
	if got != "strasse" || !reflect.DeepEqual(back, []int{0, 1, 2, 3, 4, 4, 5}) {
		t.Errorf("Fold(straße) = %q %v", got, back)
	}
}

func BenchmarkFold(b *testing.B) {
	in := "iso/linux/Debian-12.5.0-amd64-netinst.iso"
	b.ReportAllocs()
	for b.Loop() {
		Fold(in)
	}
}

// TestFoldASCIIFastPath pins that the ASCII shortcut in Fold gives exactly
// what the general path gives, for every ASCII rune (control characters and
// DEL included) alone and between other runes.
func TestFoldASCIIFastPath(t *testing.T) {
	t.Parallel()
	for r := rune(0); r < utf8.RuneSelf; r++ {
		for _, s := range []string{string(r), "aB" + string(r) + "Zz", string(r) + "\u00c9" + string(r)} {
			fast, fb := foldString(s, true)
			slow, sb := foldString(s, false)
			if fast != slow || !reflect.DeepEqual(fb, sb) {
				t.Errorf("rune %U in %q: fast (%q, %v) != slow (%q, %v)", r, s, fast, fb, slow, sb)
			}
		}
	}
}
