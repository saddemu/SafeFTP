package web

import (
	"bytes"
	"html/template"
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newR(t *testing.T) *Renderer {
	t.Helper()
	r, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func render(t *testing.T, d IndexData) string {
	t.Helper()
	var b bytes.Buffer
	if err := newR(t).Index(&b, d); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func baseData() IndexData {
	return IndexData{
		SiteName: "Files",
		Sections: []string{"isos", "docs"},
		Active:   "isos",
		Crumbs:   []Crumb{{Name: "/", Href: "/"}, {Name: "isos", Href: "/isos/"}},
		Total:    2, Page: 1, Pages: 1,
	}
}

func TestIndexEscaping(t *testing.T) {
	d := baseData()
	evil := "<script>alert(1)</script>\"'&"
	bidi := "a\u202Eb.txt"
	d.Rows = []Row{
		{Name: evil, Href: "/isos/x", Size: 1, CopyURL: "https://files.example.com/isos/x"},
		{Name: bidi, Href: "/isos/y", Size: 1, CopyURL: "https://files.example.com/isos/y"},
	}
	out := render(t, d)
	if strings.Contains(out, "<script>") || strings.Contains(out, "<script") {
		t.Fatalf("raw script in output:\n%s", out)
	}
	if !strings.Contains(out, "<bdi>&lt;script&gt;alert(1)&lt;/script&gt;&#34;&#39;&amp;</bdi>") {
		t.Fatalf("name not escaped inside bdi:\n%s", out)
	}
	if !strings.Contains(out, `title="&lt;script&gt;alert(1)&lt;/script&gt;&#34;&#39;&amp;"`) {
		t.Fatalf("title missing full escaped name:\n%s", out)
	}
	if !strings.Contains(out, "<bdi>"+bidi+"</bdi>") {
		t.Fatalf("bidi name not inside bdi:\n%s", out)
	}
}

func TestIndexStructure(t *testing.T) {
	d := baseData()
	d.Rows = []Row{
		{Name: "sub", Href: "/isos/sub/", Dir: true},
		{Name: "a b.iso", Href: "/isos/a%20b.iso", Size: 1536, ModTime: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC), CopyURL: "https://files.example.com/isos/a%20b.iso"},
	}
	out := render(t, d)
	for _, want := range []string{
		`<html lang="en">`,
		`<th scope="col">Name</th>`, `<th scope="col">Size</th>`,
		`<th scope="col">Modified</th>`, `<th scope="col">Actions</th>`,
		`<bdi>sub</bdi>/</a>`,
		`<a href="/isos/a%20b.iso" download aria-label="Download a b.iso">download</a>`,
		`<a href="https://files.example.com/isos/a%20b.iso" aria-label="Direct link to a b.iso" rel="nofollow">link</a>`,
		`<footer>`, "download only · resume supported (HTTP Range)", "verify integrity with SHA256SUMS",
		`<form role="search" method="get" action="/-/search">`,
		`<label for="q">Search</label>`,
		`<input id="q" name="q" type="search" minlength="2" maxlength="100" placeholder="search…">`,
		`<nav aria-label="Sections">`,
		`<a href="/isos/" aria-current="page">isos</a>`,
		`<a href="/docs/">docs</a>`,
		`<div class="table-wrap">`, `class="size"`, "2 items", "read-only",
		"1.5 KiB", "—",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "<h1>"); n != 1 {
		t.Errorf("h1 count = %d", n)
	}
	h1 := regexp.MustCompile(`(?s)<h1>(.*?)</h1>`).FindStringSubmatch(out)
	if h1 == nil || !strings.Contains(h1[1], `href="/isos/"`) {
		t.Errorf("breadcrumb not in h1: %v", h1)
	}
	for _, bad := range []string{"<script", "<style", "style=", "http://", "https://fonts"} {
		if strings.Contains(out, bad) {
			t.Errorf("forbidden %q in output", bad)
		}
	}
	// dir row has no actions links
	if strings.Count(out, "download</a>") != 1 {
		t.Errorf("expected exactly one download link")
	}
	// zero time -> no <time>
	if strings.Count(out, "<time ") != 1 {
		t.Errorf("expected exactly one <time>, zero time must be empty")
	}
}

func TestHrefNotDoubleEscaped(t *testing.T) {
	d := baseData()
	d.Rows = []Row{
		{Name: "a b.iso", Href: "/isos/a%20b.iso", CopyURL: "https://files.example.com/isos/a%20b.iso"},
		{Name: "evil", Href: "/isos/evil", CopyURL: "javascript:alert(1)"},
	}
	out := render(t, d)
	if !strings.Contains(out, `href="/isos/a%20b.iso"`) || strings.Contains(out, "%2520") {
		t.Fatalf("href double escaped:\n%s", out)
	}
	if strings.Contains(out, "javascript:") {
		t.Fatalf("javascript: URL not neutralised:\n%s", out)
	}
	if !strings.Contains(out, "#ZgotmplZ") {
		t.Fatalf("expected #ZgotmplZ:\n%s", out)
	}
}

func TestIndexPaginationLinks(t *testing.T) {
	d := baseData()
	out := render(t, d)
	if strings.Contains(out, `rel="prev"`) || strings.Contains(out, `rel="next"`) {
		t.Fatalf("pagination links must be absent:\n%s", out)
	}
	d.PrevHref, d.NextHref, d.Page, d.Pages = "?page=1", "?page=3", 2, 3
	out = render(t, d)
	if !strings.Contains(out, `<a href="?page=1" rel="prev">`) || !strings.Contains(out, `<a href="?page=3" rel="next">`) {
		t.Fatalf("pagination links missing:\n%s", out)
	}
	d.PrevHref = ""
	out = render(t, d)
	if strings.Contains(out, `rel="prev"`) || !strings.Contains(out, `rel="next"`) {
		t.Fatalf("only next expected:\n%s", out)
	}
}

func TestErrorPage(t *testing.T) {
	var b bytes.Buffer
	if err := newR(t).Error(&b, ErrorData{SiteName: "Files", Status: 404, Title: "Not found"}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{`<html lang="en">`, "404", "Not found", "<h1>"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"<script", "<style", "style="} {
		if strings.Contains(out, bad) {
			t.Errorf("forbidden %q", bad)
		}
	}
}

func TestHumanSize(t *testing.T) {
	for _, c := range []struct {
		n    int64
		want string
	}{
		{-5, "0 B"},
		{0, "0 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1536 * 1024, "1.5 MiB"},
		{50 << 30, "50.0 GiB"},
		{5 << 40, "5.0 TiB"},
		{1048575, "1.0 MiB"},
		{1073741823, "1.0 GiB"},
		{1<<40 - 1, "1.0 TiB"},
		{1 << 62, "4194304.0 TiB"},
	} {
		if got := HumanSize(c.n); got != c.want {
			t.Errorf("HumanSize(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}

func TestTimeFormat(t *testing.T) {
	d := baseData()
	loc := time.FixedZone("X", 3600)
	d.Rows = []Row{{Name: "f", Href: "/f", ModTime: time.Date(2026, 11, 29, 11, 0, 0, 0, loc), CopyURL: "https://files.example.com/f"}}
	out := render(t, d)
	if !strings.Contains(out, `<time datetime="2026-11-29T10:00:00Z">2026-11-29 10:00 UTC</time>`) {
		t.Fatalf("time:\n%s", out)
	}
}

func TestNoPartialWriteOnTemplateError(t *testing.T) {
	r := newR(t)
	// "layout.html" emits output, then fails at execution (undefined field).
	bad, err := template.New("layout.html").Parse("<p>partial</p>{{.Missing}}")
	if err != nil {
		t.Fatal(err)
	}
	r.index = bad
	var w countWriter
	if err := r.Index(&w, baseData()); err == nil {
		t.Fatal("expected error")
	}
	if w.n != 0 {
		t.Fatalf("wrote %d bytes despite error", w.n)
	}
}

type countWriter struct{ n int }

func (w *countWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

func TestTemplatesAreCSPClean(t *testing.T) {
	re := regexp.MustCompile(`(?i)<script|<style|\sstyle=|\son[a-z]+=|https?://|<link|<img|<iframe`)
	n := 0
	err := fs.WalkDir(templateFS, "templates", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		n++
		b, err := fs.ReadFile(templateFS, p)
		if err != nil {
			return err
		}
		if m := re.Find(b); m != nil {
			t.Errorf("%s contains forbidden %q", p, m)
		}
		return nil
	})
	if err != nil || n < 3 {
		t.Fatalf("walk: %v n=%d", err, n)
	}
}

func TestHostileNonNameContexts(t *testing.T) {
	d := IndexData{
		SiteName: `x"><script>alert(1)</script>`,
		Sections: []string{`a?b#c"><x`},
		Active:   `a?b#c"><x`,
		Crumbs:   []Crumb{{Name: "<img src=x>", Href: "javascript:alert(1)"}},
		Rows:     []Row{{Name: "a\u202Eb", Href: "/x", CopyURL: "https://files.example.com/x"}},
		Total:    1, Page: 1, Pages: 1,
	}
	out := render(t, d)
	for _, bad := range []string{"<script", "<img", "<x", "javascript:"} {
		if strings.Contains(out, bad) {
			t.Errorf("raw %q in output:\n%s", bad, out)
		}
	}
	for _, want := range []string{
		"<title>x&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;</title>",
		`<a href="/">x&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;</a>`,
		`aria-current="page">a?b#c&#34;&gt;&lt;x</a>`,
		`<a href="/a%3Fb%23c%22%3E%3Cx/" aria-current="page">`,
		`<a href="#ZgotmplZ">&lt;img src=x&gt;</a>`,
		"aria-label=\"Download a\u202Eb\"",
		"aria-label=\"Direct link to a\u202Eb\"",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	var b bytes.Buffer
	if err := newR(t).Error(&b, ErrorData{SiteName: "S", Status: 404, Title: "<b>"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<b>") || !strings.Contains(b.String(), "404 &lt;b&gt;") {
		t.Errorf("error title not escaped:\n%s", b.String())
	}
}

func TestColonNameRelativeHref(t *testing.T) {
	d := baseData()
	d.Rows = []Row{{Name: "javascript:x", Href: "./javascript:x", CopyURL: "https://files.example.com/isos/javascript:x"}}
	out := render(t, d)
	if !strings.Contains(out, `<a href="./javascript:x" download`) || strings.Contains(out, "ZgotmplZ") {
		t.Fatalf("relative colon href mangled:\n%s", out)
	}
}
