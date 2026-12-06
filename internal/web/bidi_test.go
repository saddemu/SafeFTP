package web

import (
	"html/template"
	"strings"
	"testing"

	"github.com/saddemu/safeftp/internal/i18n"
)

func TestShowBidi(t *testing.T) {
	for in, want := range map[string]string{
		"plain.txt":                      "plain.txt",
		"invoice\u202efdp.exe":           "invoice⟨U+202E⟩fdp.exe",
		"\u200e\u200f\u061c":             "⟨U+200E⟩⟨U+200F⟩⟨U+061C⟩",
		"\u202a\u202b\u202c\u202d\u202e": "⟨U+202A⟩⟨U+202B⟩⟨U+202C⟩⟨U+202D⟩⟨U+202E⟩",
		"\u2066\u2067\u2068\u2069":       "⟨U+2066⟩⟨U+2067⟩⟨U+2068⟩⟨U+2069⟩",
		"שלום.txt":                       "שלום.txt", // RTL letters themselves are fine
		"a\u2065b\u206ac":                "a\u2065b\u206ac",
		"":                               "",
	} {
		if got := ShowBidi(in); got != want {
			t.Errorf("ShowBidi(%q) = %q, want %q", in, got, want)
		}
	}
}

// htmlText is how html/template escapes text: like HTMLEscapeString, plus
// "+" as "&#43;".
func htmlText(s string) string {
	return strings.ReplaceAll(template.HTMLEscapeString(s), "+", "&#43;")
}

// bidiName is the classic RLO spoof: an .exe displayed as "invoiceexe.pdf".
const bidiName = "invoice\u202efdp.exe"

// TestIndexBidiVisible (L-02): every displayed copy of a name (link text,
// title tooltip, both visually hidden labels, crumbs) shows the bidi control
// as ⟨U+202E⟩ instead of applying it; the href keeps the real name.
func TestIndexBidiVisible(t *testing.T) {
	d := baseData(i18n.En)
	d.Crumbs = append(d.Crumbs, Crumb{Name: "dir\u202eabc", Href: "/iso/linux/dir%E2%80%AEabc/"})
	d.Rows = []Row{{Name: bidiName, Href: "./invoice%E2%80%AEfdp.exe", Size: 1, CopyURL: "https://files.example.com/iso/linux/invoice%E2%80%AEfdp.exe"}}
	out := render(t, d)
	shown := htmlText("invoice⟨U+202E⟩fdp.exe")
	if n := strings.Count(out, "<bdi>"+shown+"</bdi>"); n != 3 {
		t.Errorf("%d visible bdi copies, want 3:\n%s", n, out)
	}
	if !strings.Contains(out, `title="`+shown+`"`) {
		t.Errorf("title not visible form:\n%s", out)
	}
	if !strings.Contains(out, "<bdi>dir⟨U&#43;202E⟩abc</bdi>") {
		t.Errorf("crumb not visible form:\n%s", out)
	}
	if strings.ContainsRune(out, '\u202e') {
		t.Errorf("raw U+202E in the page:\n%s", out)
	}
	for _, href := range []string{`href="./invoice%E2%80%AEfdp.exe"`, `href="/iso/linux/dir%E2%80%AEabc/"`, `data-copy="https://files.example.com/iso/linux/invoice%E2%80%AEfdp.exe"`} {
		if !strings.Contains(out, href) {
			t.Errorf("missing %s:\n%s", href, out)
		}
	}
}

// TestSearchBidiVisible (L-02): the search page shows bidi controls in the
// highlighted segments and the tooltip visibly, segment by segment.
func TestSearchBidiVisible(t *testing.T) {
	d := searchData(i18n.En)
	h := &d.Groups[0].Hits[0]
	h.Name, h.Href = bidiName, "/iso/linux/invoice%E2%80%AEfdp.exe"
	h.Segments = []Segment{{Text: "invoice", Hit: true}, {Text: "\u202efdp.exe"}}
	out := renderSearch(t, d)
	want := `<a class="name" href="/iso/linux/invoice%E2%80%AEfdp.exe" title="/iso/linux/invoice⟨U&#43;202E⟩fdp.exe"><bdi><span class="dir">/iso/linux/</span><mark>invoice</mark>⟨U&#43;202E⟩fdp.exe</bdi></a>`
	if !strings.Contains(out, want) {
		t.Errorf("missing %s in:\n%s", want, out)
	}
	if !strings.Contains(out, "<bdi>invoice⟨U&#43;202E⟩fdp.exe</bdi>") {
		t.Errorf("visually hidden labels not visible form:\n%s", out)
	}
	if strings.ContainsRune(out, '\u202e') {
		t.Errorf("raw U+202E in the page:\n%s", out)
	}
}

// TestStripBidiAllControls: the <title> copy drops the same controls that
// ShowBidi makes visible, marks included.
func TestStripBidiAllControls(t *testing.T) {
	in := "a\u200eb\u200fc\u061cd\u202ae\u202ef\u2066g\u2069h"
	if got := StripBidi(in); got != "abcdefgh" {
		t.Fatalf("StripBidi(%q) = %q, want %q", in, got, "abcdefgh")
	}
}
