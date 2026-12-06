package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/saddemu/safeftp/internal/config"
	"github.com/saddemu/safeftp/internal/search"
)

// withIndex gives f a ready index over a few fixed documents.
func withIndex(f *fixture, extra ...search.Doc) {
	docs := []search.Doc{
		{Section: "iso", Source: "linux", Rel: "debian-12.iso", Name: "debian-12.iso", Size: 1536, ModTime: time.Date(2026, 11, 30, 13, 5, 0, 0, time.UTC)},
		{Section: "iso", Source: "linux", Rel: "sub dir/a%b.iso", Name: "a%b.iso", Size: 7},
		{Section: "docs", Source: "manual", Rel: "guide.txt", Name: "guide.txt", Size: 3},
	}
	ix := search.NewIndex(append(docs, extra...), []string{"iso", "docs"})
	f.s.search = func() (*search.Index, bool) { return ix, true }
}

type jsonResp struct {
	Q         string `json:"q"`
	Total     int    `json:"total"`
	Truncated bool   `json:"truncated"`
	Ready     bool   `json:"ready"`
	Message   string `json:"message"`
	Groups    []struct {
		Section string `json:"section"`
		Items   []struct {
			Name     string `json:"name"`
			Path     string `json:"path"`
			Href     string `json:"href"`
			Size     int64  `json:"size"`
			Mtime    string `json:"mtime"`
			Segments []struct {
				Text string `json:"text"`
				Hit  bool   `json:"hit"`
			} `json:"segments"`
		} `json:"items"`
	} `json:"groups"`
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) jsonResp {
	t.Helper()
	var r jsonResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("json: %v\n%s", err, rec.Body.String())
	}
	return r
}

func TestSearchHTML(t *testing.T) {
	f := newFixture(t)
	withIndex(f)
	rec := f.do("GET", "/-/search?q=deb")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != htmlType {
		t.Errorf("Content-Type %q", got)
	}
	if got := strings.Join(rec.Header().Values("Vary"), ","); got != "Accept-Language,Accept-Encoding" {
		t.Errorf("Vary %q", got)
	}
	checkSecurityHeaders(t, "search", rec.Header(), false)
	body := rec.Body.String()
	for _, want := range []string{
		`1 result</p>`, `<mark>deb</mark>ian-12.iso`, `<bdi><span class="dir">/iso/linux/</span>`,
		`href="/iso/linux/debian-12.iso"`, ` value="deb"`,
		`data-copy="https://files.example.com/iso/linux/debian-12.iso"`,
		`<h2 id="sec-0">iso</h2>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	it := f.do("GET", "/-/search?q=deb", "Accept-Language", "it").Body.String()
	for _, want := range []string{
		`<html lang="it"`, "1 risultato</p>", "Cerca file", "Ricerca",
	} {
		if !strings.Contains(it, want) {
			t.Errorf("italian page lacks %q:\n%s", want, it)
		}
	}
	for _, english := range []string{"1 result</p>", "Search files"} {
		if strings.Contains(it, english) {
			t.Errorf("italian page still has the English %q", english)
		}
	}
	// An escaped path segment in href, a plain one in the display path.
	pct := f.do("GET", "/-/search?q=a%25b").Body.String()
	if !strings.Contains(pct, `href="/iso/linux/sub%20dir/a%25b.iso"`) {
		t.Errorf("href not path-escaped:\n%s", pct)
	}
	head := f.do("HEAD", "/-/search?q=deb")
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Errorf("HEAD: %d, %d body bytes", head.Code, head.Body.Len())
	}
}

// TestSearchTitleStripsBidi pins that bidi formatting characters in the
// echoed query cannot reorder the tab title, while the input keeps the raw
// (escaped) query.
func TestSearchTitleStripsBidi(t *testing.T) {
	f := newFixture(t)
	withIndex(f)
	rec := f.do("GET", "/-/search?q="+url.QueryEscape("de\u202eb\u2066i"))
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<title>Search: debi — Test Mirror</title>") {
		t.Errorf("title not stripped:\n%s", body[:min(len(body), 600)])
	}
	if start, end := strings.Index(body, "<title>"), strings.Index(body, "</title>"); start < 0 || end < start ||
		strings.ContainsAny(body[start:end], "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069") {
		t.Errorf("title still carries a bidi control")
	}
	if !strings.Contains(body, ` value="de`+"\u202e"+`b`+"\u2066"+`i"`) {
		t.Errorf("input value lost the raw query")
	}
}

func TestSearchJSON(t *testing.T) {
	f := newFixture(t)
	withIndex(f)
	rec := f.do("GET", "/-/api/search?q=deb")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	h := rec.Header()
	if got := h.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type %q", got)
	}
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	checkSecurityHeaders(t, "search api", h, false)
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &generic); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for k := range generic {
		keys[k] = true
	}
	for _, k := range []string{"q", "total", "truncated", "groups", "ready", "message"} {
		if !keys[k] {
			t.Errorf("missing key %q", k)
		}
		delete(keys, k)
	}
	if len(keys) != 0 {
		t.Errorf("unexpected keys %v", keys)
	}
	r := decodeJSON(t, rec)
	if !r.Ready || r.Q != "deb" || r.Total != 1 || r.Truncated || r.Message != "" || len(r.Groups) != 1 {
		t.Fatalf("response %+v", r)
	}
	g := r.Groups[0]
	if g.Section != "iso" || len(g.Items) != 1 {
		t.Fatalf("group %+v", g)
	}
	it := g.Items[0]
	if it.Name != "debian-12.iso" || it.Path != "/iso/linux/debian-12.iso" || it.Href != "/iso/linux/debian-12.iso" ||
		it.Size != 1536 || it.Mtime != "2026-11-30T13:05:00Z" {
		t.Errorf("item %+v", it)
	}
	var joined string
	for _, s := range it.Segments {
		joined += s.Text
	}
	if joined != "debian-12.iso" {
		t.Errorf("segments join to %q", joined)
	}
	if !strings.Contains(rec.Body.String(), `{"text":"deb","hit":true}`) {
		t.Errorf("body %s", rec.Body.String())
	}
	// The href escapes every segment; the path does not.
	pct := decodeJSON(t, f.do("GET", "/-/api/search?q=a%25b")).Groups[0].Items[0]
	if pct.Href != "/iso/linux/sub%20dir/a%25b.iso" || pct.Path != "/iso/linux/sub dir/a%b.iso" {
		t.Errorf("escaping: href %q path %q", pct.Href, pct.Path)
	}
	// Italian message text on no results.
	none := decodeJSON(t, f.do("GET", "/-/api/search?q=zzzz", "Accept-Language", "it"))
	if none.Message != "Nessun file corrisponde." || none.Total != 0 || !none.Ready || none.Groups == nil {
		t.Errorf("none %+v", none)
	}
	head := f.do("HEAD", "/-/api/search?q=deb")
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Errorf("HEAD: %d, %d body bytes", head.Code, head.Body.Len())
	}
}

// TestSearchJSONMtimeZone pins that mtime is rendered in the configured
// zone, with its offset, not in the zone the index stored.
func TestSearchJSONMtimeZone(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.Timezone = "Europe/Rome" })
	withIndex(f)
	r := decodeJSON(t, f.do("GET", "/-/api/search?q=deb"))
	if len(r.Groups) != 1 || len(r.Groups[0].Items) != 1 {
		t.Fatalf("response %+v", r)
	}
	if got, want := r.Groups[0].Items[0].Mtime, "2026-11-30T14:05:00+01:00"; got != want {
		t.Errorf("mtime = %q, want %q", got, want)
	}
}

func TestSearchJSONGzip(t *testing.T) {
	f := newFixture(t)
	var docs []search.Doc
	for i := range 40 {
		n := "bulk-file-" + strings.Repeat("x", 20) + string(rune('a'+i%26)) + ".bin"
		docs = append(docs, search.Doc{Section: "iso", Source: "linux", Rel: n, Name: n})
	}
	withIndex(f, docs...)
	plain := f.do("GET", "/-/api/search?q=bulk")
	zipped := f.do("GET", "/-/api/search?q=bulk", "Accept-Encoding", "gzip")
	if zipped.Header().Get("Content-Encoding") != "gzip" || plain.Header().Get("Content-Encoding") != "" {
		t.Fatalf("encodings %q / %q", zipped.Header().Get("Content-Encoding"), plain.Header().Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(bytes.NewReader(zipped.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(zr)
	if !bytes.Equal(got, plain.Body.Bytes()) {
		t.Errorf("gzip body differs")
	}
	if !strings.Contains(strings.Join(zipped.Header().Values("Vary"), ","), "Accept-Encoding") {
		t.Errorf("Vary %q", zipped.Header().Values("Vary"))
	}
}

func TestSearchTruncated(t *testing.T) {
	f := newFixture(t)
	var docs []search.Doc
	for i := range 205 {
		n := "many-" + strings.Repeat("0", 3) + url.PathEscape(string(rune('a'+i%26))) + strings.Repeat("1", i%7) + ".bin"
		docs = append(docs, search.Doc{Section: "iso", Source: "linux", Rel: "d" + strings.Repeat("z", i) + "/" + n, Name: n})
	}
	withIndex(f, docs...)
	r := decodeJSON(t, f.do("GET", "/-/api/search?q=many"))
	n := 0
	for _, g := range r.Groups {
		n += len(g.Items)
	}
	if r.Total != 205 || !r.Truncated || n != 200 {
		t.Errorf("total %d truncated %v items %d", r.Total, r.Truncated, n)
	}
	if body := f.do("GET", "/-/search?q=many").Body.String(); !strings.Contains(body, "Showing the first 200 results. Refine the search.") {
		t.Errorf("no truncation note")
	}
}

func TestSearchHostileQueries(t *testing.T) {
	f := newFixture(t)
	withIndex(f)
	cases := []struct {
		name, query, msg string
	}{
		{"short", "q=a", "Type at least 2 characters."},
		{"empty", "q=", "Type at least 2 characters."},
		{"absent", "", "Type at least 2 characters."},
		{"long", "q=" + strings.Repeat("%C3%A9", 101), "Use at most 100 characters."},
		{"nul", "q=%00ab", "This search is not valid."},
		{"crlf", "q=a%0D%0Ab", "This search is not valid."},
		{"badescape", "q=%ZZ", "This search is not valid."},
		{"badutf8", "q=%FF%FE", "This search is not valid."},
		{"repeated", "q=a&q=b", "This search is not valid."},
		{"regex", "q=.*", "No files match."},
		{"class", "q=[a-z]", "No files match."},
		{"percent", "q=%25", "Type at least 2 characters."},
		{"nine tokens", "q=a1+b2+c3+d4+e5+f6+g7+h8+i9", "No files match."},
		{"huge", "q=" + strings.Repeat("a", 8192), "Use at most 100 characters."},
	}
	for _, c := range cases {
		for _, route := range []string{"/-/search?", "/-/api/search?"} {
			rec := f.do("GET", route+c.query)
			if rec.Code != 200 {
				t.Errorf("%s %s: status %d", route, c.name, rec.Code)
				continue
			}
			if strings.Contains(route, "api") {
				r := decodeJSON(t, rec)
				if r.Message != c.msg || r.Total != 0 || len(r.Groups) != 0 || !r.Ready || r.Truncated {
					t.Errorf("%s: %+v, want message %q", c.name, r, c.msg)
				}
			} else if want := `<p class="count" role="status">` + c.msg + `</p>`; !strings.Contains(rec.Body.String(), want) {
				t.Errorf("%s: html lacks %q", c.name, want)
			}
		}
	}
	// Other parameters are ignored; a key escape still names q.
	if r := decodeJSON(t, f.do("GET", "/-/api/search?page=9&%71=deb&x=1")); r.Total != 1 {
		t.Errorf("escaped key: %+v", r)
	}
	// "." and "*" are literal: no match for names that lack them.
	if r := decodeJSON(t, f.do("GET", "/-/api/search?q=de.ian")); r.Total != 0 {
		t.Errorf("dot matched as regex: %+v", r)
	}
}

func TestSearchNotReady(t *testing.T) {
	f := newFixture(t) // no Options.Search: nil means not ready
	rec := f.do("GET", "/-/search?q=deb")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<p class="count" role="status">The search index is being built. Try again shortly.</p>`) {
		t.Errorf("html: %d\n%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), ` value="deb"`) {
		t.Errorf("query not kept")
	}
	r := decodeJSON(t, f.do("GET", "/-/api/search?q=deb"))
	if r.Ready || r.Message != "The search index is being built. Try again shortly." || r.Total != 0 || r.Groups == nil {
		t.Errorf("json %+v", r)
	}
	// A ready func that reports not ready behaves the same.
	f.s.search = func() (*search.Index, bool) { return nil, false }
	if r := decodeJSON(t, f.do("GET", "/-/api/search?q=deb")); r.Ready {
		t.Errorf("ready: %+v", r)
	}
	f.s.search = func() (*search.Index, bool) { return nil, true }
	if r := decodeJSON(t, f.do("GET", "/-/api/search?q=deb")); r.Ready {
		t.Errorf("nil index counted as ready: %+v", r)
	}
}

func TestSearchRateLimited(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.Limits.HTMLRPS = 1
		c.Limits.HTMLBurst = 2
	})
	withIndex(f)
	now := fixedMtime
	f.s.html.now = func() time.Time { return now }
	if got := f.do("GET", "/-/search?q=deb").Code; got != 200 {
		t.Fatalf("1st: %d", got)
	}
	if got := f.do("GET", "/-/api/search?q=deb").Code; got != 200 {
		t.Fatalf("2nd: %d", got)
	}
	checkErrorResponse(t, "html", f.do("GET", "/-/search?q=deb"), 429)
	checkErrorResponse(t, "api", f.do("GET", "/-/api/search?q=deb"), 429)
}

func TestSearchMethods(t *testing.T) {
	f := newFixture(t)
	withIndex(f)
	for _, p := range []string{"/-/search?q=deb", "/-/api/search?q=deb"} {
		checkErrorResponse(t, "POST "+p, f.do("POST", p), 405)
	}
	// Other /-/ paths stay 404.
	for _, p := range []string{"/-/search/", "/-/api/", "/-/api/search/x", "/-/searchx"} {
		checkErrorResponse(t, p, f.do("GET", p), 404)
	}
}

func TestSearchQueryLogging(t *testing.T) {
	long := strings.Repeat("é", 150)
	reqs := []string{
		"/-/search?q=deb", "/-/api/search?q=" + url.QueryEscape(long), "/-/search?q=%ZZ",
		"/iso/linux/?q=secretquery", "/-/healthz?q=secretquery", "/-/api/search?page=1",
	}
	off := newFixture(t)
	withIndex(off)
	for _, p := range reqs {
		off.do("GET", p)
	}
	for _, r := range requestRecords(t, off.logs.String()) {
		if _, ok := r["q"]; ok {
			t.Errorf("q logged with log.queries off: %v", r)
		}
	}
	if strings.Contains(off.logs.String(), "secretquery") || strings.Contains(off.logs.String(), "deb") {
		t.Errorf("query text in logs:\n%s", off.logs.String())
	}

	on := newFixture(t, func(c *config.Config) { c.Log.Queries = true })
	withIndex(on)
	for _, p := range reqs {
		on.do("GET", p)
	}
	recs := requestRecords(t, on.logs.String())
	if len(recs) != len(reqs) {
		t.Fatalf("%d records", len(recs))
	}
	want := []any{"deb", strings.Repeat("é", 100), "%ZZ", nil, nil, nil}
	for i, r := range recs {
		got, ok := r["q"]
		if want[i] == nil {
			if ok {
				t.Errorf("%s: unexpected q %v", reqs[i], got)
			}
			continue
		}
		if got != want[i] {
			t.Errorf("%s: q = %v, want %v", reqs[i], got, want[i])
		}
	}
}

// A failure to encode the JSON answer sends the generic 500 page in the
// negotiated language (writeErrorLang), not the default one.
func TestSearchJSONMarshalFailureLang(t *testing.T) {
	f := newFixture(t)
	withIndex(f)
	f.s.marshalJSON = func(any) ([]byte, error) { return nil, errors.New("boom") }
	rec := f.do("GET", "/-/api/search?q=deb", "Accept-Language", "it")
	if rec.Code != 500 {
		t.Fatalf("status %d, want 500", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "Errore interno del server") {
		t.Errorf("500 page is not Italian:\n%s", body)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	en := f.do("GET", "/-/api/search?q=deb")
	if en.Code != 500 || !strings.Contains(en.Body.String(), "Internal server error") {
		t.Errorf("default language: %d %q", en.Code, en.Body.String())
	}
}
