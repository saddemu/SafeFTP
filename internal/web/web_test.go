package web

import (
	"bytes"
	"fmt"
	"html/template"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/i18n"
)

var rome = time.FixedZone("CET", 3600)

func newR(t *testing.T) *Renderer {
	t.Helper()
	a, err := LoadAssets(testAssetFS(), "dist")
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRenderer(a)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func chrome(l i18n.Lang) Chrome {
	return Chrome{
		SiteName: "Files",
		L:        i18n.For(l),
		Loc:      rome,
		TZ:       "Europe/Rome",
		Sections: []string{"isos", "docs"},
		Active:   "isos",
	}
}

func baseData(l i18n.Lang) IndexData {
	c := chrome(l)
	c.Title = "/ iso / linux /"
	return IndexData{
		Chrome:  c,
		Crumbs:  []Crumb{{Name: "/", Href: "/"}, {Name: "iso", Href: "/iso/"}, {Name: "linux", Href: "/iso/linux/"}},
		Total:   3,
		PageNum: 1, Pages: 1,
	}
}

func render(t *testing.T, d IndexData) string {
	t.Helper()
	var b bytes.Buffer
	if err := newR(t).Index(&b, d); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func renderErr(t *testing.T, l i18n.Lang, status int) string {
	t.Helper()
	var b bytes.Buffer
	if err := newR(t).Error(&b, ErrorData{Chrome: chrome(l), Status: status}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func sampleRows() []Row {
	return []Row{
		{Name: "sub", Href: "./sub/", Dir: true},
		{Name: "a b.iso", Href: "./a%20b.iso", Size: 1536, ModTime: time.Date(2026, 11, 30, 13, 5, 0, 0, time.UTC), CopyURL: "https://files.example.com/iso/linux/a%20b.iso"},
	}
}

func TestIndexEN(t *testing.T) {
	d := baseData(i18n.En)
	d.Rows = sampleRows()
	d.Total = 1
	out := render(t, d)
	// html-validate (recommended) wants an uppercase DOCTYPE.
	if !strings.HasPrefix(out, "<!DOCTYPE html>\n") {
		t.Errorf("page must start with <!DOCTYPE html>:\n%.80s", out)
	}
	// A labelled <section> is the native region (html-validate prefer-native-element).
	if strings.Contains(out, `role="region"`) {
		t.Errorf("role=region instead of a native <section>")
	}
	for _, want := range []string{
		`<html lang="en">`,
		`<title>/ iso / linux / — Files</title>`,
		`<p class="count">1 item</p>`,
		`<th scope="col">Name</th>`, `<th scope="col">Size</th>`,
		`<th scope="col">Modified (Europe/Rome)</th>`, `<th scope="col">Actions</th>`,
		`<time datetime="2026-11-30T14:05:00&#43;01:00">30 Nov 2026 14:05</time>`,
		`<link rel="stylesheet" href="/-/static/app.ABCDEFGH.css">`,
		`<link rel="preload" href="/-/static/jetbrains-mono-400.YZ234567.woff2" as="font" type="font/woff2" crossorigin>`,
		`<link rel="icon" href="/-/static/favicon.QRSTUVWX.svg" type="image/svg+xml">`,
		`<script type="module" src="/-/static/app.IJKLMNOP.js"></script>`,
		`<a class="skip" href="#main">Skip to content</a>`,
		`<button type="submit" class="vh-focusable">Search</button>`,
		`<label class="vh" for="q">Search files</label>`,
		`<span class="badge">read-only</span>`,
		`<a class="site-name" href="/">Files</a>`,
		`<nav class="sections" aria-label="Sections">`,
		`<a href="/isos/" aria-current="page">isos</a>`,
		`<main id="main" tabindex="-1">`,
		`<h1 id="title" class="crumbs">`,
		`<section class="table-wrap" tabindex="0" aria-labelledby="title">`,
		`<tr class="row dir">`, `<tr class="row file">`,
		`<td class="size">—</td>`, `<td class="size">1.5 KiB</td>`,
		`<a class="name" href="./sub/" title="sub"><bdi>sub</bdi>/</a>`,
		`<footer class="site">`, "download only · resume supported (HTTP Range)",
		`<span class="sep" aria-hidden="true">/</span>`,
		`<a class="icon dl" href="./a%20b.iso" download>`,
		`<span class="vh">Download <bdi>a b.iso</bdi></span>`,
		`<a class="icon copy" href="https://files.example.com/iso/linux/a%20b.iso" rel="nofollow" data-copy="https://files.example.com/iso/linux/a%20b.iso" data-label-copy="Copy direct link to" data-label-copied="copied" data-label-fallback="Copy this link:">`,
		`<span class="vh">Direct link to <bdi>a b.iso</bdi></span>`,
		`class="i-check"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	d.Total = 3
	if out := render(t, d); !strings.Contains(out, `<p class="count">3 items</p>`) {
		t.Errorf("plural count missing:\n%s", out)
	}
	// directory row has no actions
	if strings.Count(out, `class="icon dl"`) != 1 {
		t.Errorf("expected exactly one download link")
	}
}

func TestIndexIT(t *testing.T) {
	d := baseData(i18n.It)
	d.Rows = sampleRows()
	d.Total = 1
	out := render(t, d)
	for _, want := range []string{
		`<html lang="it">`,
		`<title>/ iso / linux / — Files</title>`,
		`<p class="count">1 elemento</p>`,
		`<th scope="col">Nome</th>`, `<th scope="col">Dimensione</th>`,
		`<th scope="col">Modificato (Europe/Rome)</th>`, `<th scope="col">Azioni</th>`, //nolint:misspell // Italian word
		`<time datetime="2026-11-30T14:05:00&#43;01:00">30 nov 2026 14:05</time>`,
		`<a class="skip" href="#main">Vai al contenuto</a>`,
		`<button type="submit" class="vh-focusable">Cerca</button>`,
		`<span class="vh">Scarica <bdi>a b.iso</bdi></span>`,
		`<span class="badge">sola lettura</span>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	d.Total = 3
	if out := render(t, d); !strings.Contains(out, `<p class="count">3 elementi</p>`) {
		t.Errorf("plural count missing:\n%s", out)
	}
}

func TestHomeTitleAndCrumbs(t *testing.T) {
	d := baseData(i18n.En)
	d.Title = ""
	d.Crumbs = []Crumb{{Name: "/", Href: "/"}}
	out := render(t, d)
	if !strings.Contains(out, `<title>Files</title>`) {
		t.Errorf("home title:\n%s", out)
	}
	h1 := regexp.MustCompile(`(?s)<h1 id="title" class="crumbs">(.*?)</h1>`).FindStringSubmatch(out)
	if h1 == nil || !strings.Contains(h1[1], `href="/"`) || !strings.Contains(h1[1], `<span class="vh">Files</span>`) {
		t.Errorf("home crumb: %v", h1)
	}
	if n := strings.Count(out, "<h1"); n != 1 {
		t.Errorf("h1 count = %d", n)
	}
}

func TestIndexPagination(t *testing.T) {
	d := baseData(i18n.En)
	out := render(t, d)
	if strings.Contains(out, `rel="prev"`) || strings.Contains(out, `rel="next"`) || strings.Contains(out, `class="pages"`) {
		t.Fatalf("pagination must be absent:\n%s", out)
	}
	d.PrevHref, d.NextHref, d.PageNum, d.Pages = "?page=1", "?page=3", 2, 3
	out = render(t, d)
	for _, want := range []string{
		`<nav class="pages" aria-label="Pagination">`,
		`<a href="?page=1" rel="prev">Previous</a>`,
		`<a href="?page=3" rel="next">Next</a>`,
		`Page 2 of 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	d.PrevHref = ""
	out = render(t, d)
	if strings.Contains(out, `rel="prev"`) || !strings.Contains(out, `rel="next"`) {
		t.Fatalf("only next expected:\n%s", out)
	}
	d.Chrome = chrome(i18n.It)
	if out = render(t, d); !strings.Contains(out, "Pagina 2 di 3") || !strings.Contains(out, ">Successiva</a>") {
		t.Fatalf("italian pagination:\n%s", out)
	}
}

var errStatuses = []int{404, 405, 416, 429, 500, 503}

func allRenders(t *testing.T) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, l := range []i18n.Lang{i18n.En, i18n.It} {
		d := baseData(l)
		d.Rows = sampleRows()
		m[fmt.Sprintf("index-%s", l)] = render(t, d)
		h := baseData(l)
		h.Title = ""
		h.Crumbs = h.Crumbs[:1]
		m[fmt.Sprintf("home-%s", l)] = render(t, h)
		p := d
		p.PrevHref, p.NextHref, p.PageNum, p.Pages = "?page=1", "?page=3", 2, 3
		m[fmt.Sprintf("paged-%s", l)] = render(t, p)
		m[fmt.Sprintf("search-%s", l)] = renderSearch(t, searchData(l))
		sd := searchData(l)
		sd.Truncated = true
		m[fmt.Sprintf("search-truncated-%s", l)] = renderSearch(t, sd)
		m[fmt.Sprintf("search-empty-%s", l)] = renderSearch(t, SearchData{Chrome: chrome(l), Message: "msg"})
		for _, s := range errStatuses {
			m[fmt.Sprintf("err%d-%s", s, l)] = renderErr(t, l, s)
		}
	}
	return m
}

func TestNoMissingKeys(t *testing.T) {
	marker := regexp.MustCompile(`![a-z0-9_.]+!`)
	for name, out := range allRenders(t) {
		if m := marker.FindString(out); m != "" {
			t.Errorf("%s: missing i18n key %q", name, m)
		}
	}
}

func TestCSPClean(t *testing.T) {
	bad := regexp.MustCompile(`(?i)\sstyle=|\son[a-z]+=|javascript:`)
	script := regexp.MustCompile(`(?i)<script[^>]*>`) // RE2 has no lookahead: check src= per tag
	ref := regexp.MustCompile(`(?:src|href)="(/-/static/[^"]*)"`)
	a, err := LoadAssets(testAssetFS(), "dist")
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range allRenders(t) {
		if m := bad.FindString(out); m != "" {
			t.Errorf("%s: forbidden %q", name, m)
		}
		for _, tag := range script.FindAllString(out, -1) {
			if !regexp.MustCompile(`(?i)\ssrc="`).MatchString(tag) {
				t.Errorf("%s: inline script %q", name, tag)
			}
		}
		refs := ref.FindAllStringSubmatch(out, -1)
		if len(refs) != 4 {
			t.Errorf("%s: %d asset refs, want 4", name, len(refs))
		}
		for _, r := range refs {
			if _, ok := a.Lookup(strings.TrimPrefix(r[1], "/-/static/")); !ok {
				t.Errorf("%s: %s does not resolve", name, r[1])
			}
		}
	}
}

func TestIndexHostileNames(t *testing.T) {
	for _, name := range []string{"a\"b", "<script>x</script>", "\u202Eevil.txt", strings.Repeat("é", 127)} {
		d := baseData(i18n.En)
		d.Rows = []Row{{Name: name, Href: "./x", Size: 1, CopyURL: "https://files.example.com/x"}}
		out := render(t, d)
		esc := htmlText(ShowBidi(name))
		if strings.Contains(out, "<script>x") {
			t.Errorf("%q: raw script", name)
		}
		if n := strings.Count(out, "<bdi>"+esc+"</bdi>"); n != 3 {
			t.Errorf("%q: %d bdi-isolated occurrences, want 3 (name + 2 accessible names):\n%s", name, n, out)
		}
		if !strings.Contains(out, `title="`+esc+`"`) {
			t.Errorf("%q: title lacks full name", name)
		}
		if n := strings.Count(out, esc); n != 4 {
			t.Errorf("%q: %d occurrences, want 4 (3 bdi + title)", name, n)
		}
	}
}

func TestErrorPage(t *testing.T) {
	for _, c := range []struct {
		l    i18n.Lang
		h1   string
		home string
	}{
		{i18n.En, "<h1>404 Not found</h1>", "Back to the index"},
		{i18n.It, "<h1>404 Non trovato</h1>", "Torna all&#39;indice"},
	} {
		out := renderErr(t, c.l, 404)
		if !strings.HasPrefix(out, "<!DOCTYPE html>\n") {
			t.Errorf("%s: error page must start with <!DOCTYPE html>", c.l)
		}
		if !strings.Contains(out, c.h1) || !strings.Contains(out, `href="/">`+c.home+`</a>`) {
			t.Errorf("%s:\n%s", c.l, out)
		}
		if strings.Contains(out, "<table") {
			t.Errorf("%s: table on error page", c.l)
		}
	}
	if out := renderErr(t, i18n.En, 503); !strings.Contains(out, "<title>503 Service unavailable — Files</title>") {
		t.Errorf("error title:\n%s", out)
	}
}

func TestUnknownAssetIsRenderError(t *testing.T) {
	r := newR(t)
	r.assets = &Assets{}
	var w countWriter
	if err := r.Index(&w, baseData(i18n.En)); err == nil || w.n != 0 {
		t.Fatalf("err=%v written=%d", err, w.n)
	}
}

func TestHostileNonNameContexts(t *testing.T) {
	d := baseData(i18n.En)
	d.SiteName = `x"><script>alert(1)</script>`
	d.Sections = []string{`a?b#c"><x`}
	d.Active = `a?b#c"><x`
	d.Crumbs = []Crumb{{Name: "/", Href: "/"}, {Name: "<img src=x>", Href: "javascript:alert(1)"}}
	d.Rows = []Row{{Name: "a\u202Eb", Href: "./x", CopyURL: "https://files.example.com/x"}}
	out := render(t, d)
	for _, bad := range []string{"<script>", "<img", "<x", "javascript:"} {
		if strings.Contains(out, bad) {
			t.Errorf("raw %q in output:\n%s", bad, out)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;</title>",
		`<a href="/a%3Fb%23c%22%3E%3Cx/" aria-current="page">`,
		`<a href="#ZgotmplZ">`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHrefNotDoubleEscaped(t *testing.T) {
	d := baseData(i18n.En)
	d.Rows = []Row{
		{Name: "a b.iso", Href: "./a%20b.iso", CopyURL: "https://files.example.com/isos/a%20b.iso"},
		{Name: "evil", Href: "./evil", CopyURL: "javascript:alert(1)"},
	}
	out := render(t, d)
	if !strings.Contains(out, `href="./a%20b.iso"`) || strings.Contains(out, "%2520") {
		t.Fatalf("href double escaped:\n%s", out)
	}
	// data-copy is inert text (the script only writes it to the clipboard);
	// the navigable href must be neutralised.
	if strings.Contains(out, `href="javascript:`) || !strings.Contains(out, `href="#ZgotmplZ"`) {
		t.Fatalf("javascript: URL not neutralised:\n%s", out)
	}
}

func TestColonNameRelativeHref(t *testing.T) {
	d := baseData(i18n.En)
	d.Rows = []Row{{Name: "javascript:x", Href: "./javascript:x", CopyURL: "https://files.example.com/isos/javascript:x"}}
	out := render(t, d)
	if !strings.Contains(out, `href="./javascript:x"`) || strings.Contains(out, "ZgotmplZ") {
		t.Fatalf("relative colon href mangled:\n%s", out)
	}
}

func TestZeroTimeOmitted(t *testing.T) {
	d := baseData(i18n.En)
	d.Rows = []Row{{Name: "f", Href: "./f", CopyURL: "https://files.example.com/f"}}
	if out := render(t, d); strings.Contains(out, "<time ") {
		t.Fatalf("zero time must render nothing:\n%s", out)
	}
}

func TestTemplateSourcesHaveNoStyleOrHandlers(t *testing.T) {
	re := regexp.MustCompile(`(?i)\sstyle=|\son[a-z]+=|javascript:|https?://|<style`)
	for _, p := range []string{"layout.html", "index.html", "error.html", "icons.html"} {
		b, err := templateFS.ReadFile("templates/" + p)
		if err != nil {
			t.Fatal(err)
		}
		if m := re.Find(b); m != nil {
			t.Errorf("%s contains %q", p, m)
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

func TestNoPartialWriteOnTemplateError(t *testing.T) {
	r := newR(t)
	// "layout.html" emits output, then fails at execution (undefined field).
	bad, err := template.New("layout.html").Parse("<p>partial</p>{{.Missing}}")
	if err != nil {
		t.Fatal(err)
	}
	r.index = bad
	var w countWriter
	if err := r.Index(&w, baseData(i18n.En)); err == nil {
		t.Fatal("expected error")
	}
	if w.n != 0 {
		t.Fatalf("wrote %d bytes despite error", w.n)
	}
}

type countWriter struct{ n int }

func (w *countWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

func searchData(l i18n.Lang) SearchData {
	c := chrome(l)
	c.Query = "deb"
	return SearchData{
		Chrome: c,
		Total:  1,
		Limit:  200,
		Groups: []SearchGroup{{Section: "iso", Hits: []SearchHit{{
			Row:      Row{Name: "debian-12.iso", Href: "/iso/linux/debian-12.iso", Size: 1536, CopyURL: "https://files.example.com/iso/linux/debian-12.iso"},
			Prefix:   "/iso/linux/",
			Segments: []Segment{{Text: "", Hit: false}, {Text: "deb", Hit: true}, {Text: "ian-12.iso"}},
		}}}},
	}
}

func renderSearch(t *testing.T, d SearchData) string {
	t.Helper()
	var b bytes.Buffer
	if err := newR(t).Search(&b, d); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestSearchTemplate(t *testing.T) {
	out := renderSearch(t, searchData(i18n.En))
	for _, want := range []string{
		`<title>Search: deb — Files</title>`,
		`<input id="q" name="q" type="search" minlength="2" maxlength="100" placeholder="search…" autocomplete="off" value="deb">`,
		`<h1 id="title">Search</h1>`,
		`<p class="count" role="status">1 result</p>`,
		"<h2 id=\"sec-0\">iso</h2>\n<section class=\"table-wrap\" tabindex=\"0\" aria-labelledby=\"sec-0\">",
		`data-label-error="This search is not valid." data-label-one="{0} result" data-label-other="{0} results"`,
		`<a class="name" href="/iso/linux/debian-12.iso" title="/iso/linux/debian-12.iso"><bdi><span class="dir">/iso/linux/</span><mark>deb</mark>ian-12.iso</bdi></a>`,
		`<td class="size">1.5 KiB</td>`,
		`<a class="icon dl" href="/iso/linux/debian-12.iso" download>`,
		`<span class="vh">Direct link to <bdi>debian-12.iso</bdi></span>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<p class=\"note\">") {
		t.Errorf("truncation note without truncation")
	}
	if it := renderSearch(t, searchData(i18n.It)); !strings.Contains(it, `1 risultato</p>`) || !strings.Contains(it, "<h1 id=\"title\">Ricerca</h1>") {
		t.Errorf("italian search page:\n%s", it)
	}
	d := searchData(i18n.En)
	d.Total, d.Truncated = 250, true
	out = renderSearch(t, d)
	for _, want := range []string{`250 results</p>`, `<p class="note">Showing the first 200 results. Refine the search.</p>`} {
		if !strings.Contains(out, want) {
			t.Errorf("truncated page lacks %q", want)
		}
	}
	d = SearchData{Chrome: chrome(i18n.En), Message: "No files match."}
	out = renderSearch(t, d)
	if !strings.Contains(out, `<p class="count" role="status">No files match.</p>`) || strings.Contains(out, "<section class=\"table-wrap\"") {
		t.Errorf("message page:\n%s", out)
	}
	if strings.Contains(out, ` value="`) {
		t.Errorf("empty query must not set a value")
	}
	checkSearchHostile(t)
}

func checkSearchHostile(t *testing.T) {
	t.Helper()
	for _, s := range []string{`a"><script>x</script>`, "<mark>", "\u202eevil", "&amp;"} {
		d := searchData(i18n.En)
		d.Query = s
		d.Groups[0].Hits[0].Segments = []Segment{{Text: s, Hit: true}, {Text: s}}
		d.Groups[0].Hits[0].Prefix = s
		d.Groups[0].Hits[0].Name = s
		out := renderSearch(t, d)
		esc := htmlText(ShowBidi(s))
		if strings.Contains(out, "<script>x") || strings.Contains(out, "<mark><mark>") {
			t.Errorf("%q: unescaped text", s)
		}
		// The query is the visitor's own text: echoed as typed.
		if !strings.Contains(out, `value="`+template.HTMLEscapeString(s)+`"`) {
			t.Errorf("%q: input value not escaped:\n%s", s, out)
		}
		if !strings.Contains(out, "<mark>"+esc+"</mark>"+esc+"</bdi></a>") {
			t.Errorf("%q: segments not escaped inside bdi:\n%s", s, out)
		}
		if n := strings.Count(out, "<mark>"); n != 1 {
			t.Errorf("%q: %d <mark> tags, want 1", s, n)
		}
	}
}
