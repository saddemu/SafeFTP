package server

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/saddemu/safeftp/internal/config"
)

func hasVaryAL(h http.Header) bool {
	for _, v := range h.Values("Vary") {
		for p := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), "Accept-Language") {
				return true
			}
		}
	}
	return false
}

func TestLangNegotiation(t *testing.T) {
	auto := newFixture(t)
	rec := auto.do("GET", "/iso/linux/", "Accept-Language", "it")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<html lang="it"`) || !strings.Contains(rec.Body.String(), "elementi") {
		t.Fatalf("auto+it: status %d body lacks Italian markers", rec.Code)
	}
	if !hasVaryAL(rec.Header()) {
		t.Errorf("auto listing: Vary = %q, want Accept-Language", rec.Header().Values("Vary"))
	}
	if rec := auto.do("GET", "/iso/linux/"); !strings.Contains(rec.Body.String(), `<html lang="en"`) || !hasVaryAL(rec.Header()) {
		t.Errorf("auto without header must be English with Vary")
	}

	fixed := newFixture(t, func(c *config.Config) { c.Language = "en" })
	rec = fixed.do("GET", "/iso/linux/", "Accept-Language", "it")
	if !strings.Contains(rec.Body.String(), `<html lang="en"`) || strings.Contains(rec.Body.String(), "elementi") {
		t.Error("language en must ignore Accept-Language")
	}
	if hasVaryAL(rec.Header()) {
		t.Errorf("language en: Vary = %q, want none", rec.Header().Values("Vary"))
	}
	if rec := fixed.do("GET", "/nope", "Accept-Language", "it"); hasVaryAL(rec.Header()) || !strings.Contains(rec.Body.String(), "Not found") {
		t.Error("language en 404 must be English without Vary")
	}

	rec = auto.do("GET", "/nope", "Accept-Language", "it")
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "Non trovato") || !strings.Contains(rec.Body.String(), `<html lang="it"`) {
		t.Errorf("auto+it 404: %d %q", rec.Code, rec.Body.String())
	}
	if !hasVaryAL(rec.Header()) {
		t.Error("error page lacks Vary: Accept-Language")
	}
	// Other generic pages come in Italian too.
	rec = auto.do("POST", "/iso/", "Accept-Language", "it")
	if rec.Code != 405 || !strings.Contains(rec.Body.String(), `<html lang="it"`) {
		t.Errorf("405 it: %d", rec.Code)
	}

	garbage := strings.Repeat("x;q=0.5,", 1300) // ~10 KB
	rec = auto.do("GET", "/iso/linux/", "Accept-Language", garbage)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<html lang="en"`) {
		t.Errorf("garbage Accept-Language: %d", rec.Code)
	}
}

func TestListingETagVariesByLanguage(t *testing.T) {
	f := newFixture(t)
	en := f.do("GET", "/iso/linux/", "Accept-Language", "en")
	etag := en.Header().Get("Etag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	it := f.do("GET", "/iso/linux/", "Accept-Language", "it", "If-None-Match", etag)
	if it.Code != 200 {
		t.Fatalf("it with en ETag: %d, want 200", it.Code)
	}
	if it.Header().Get("Etag") == etag {
		t.Error("Italian ETag equals English ETag")
	}
	nm := f.do("GET", "/iso/linux/", "Accept-Language", "en", "If-None-Match", etag)
	if nm.Code != 304 {
		t.Fatalf("en revalidation: %d, want 304", nm.Code)
	}
	if !hasVaryAL(nm.Header()) {
		t.Errorf("304 Vary = %q, want Accept-Language", nm.Header().Values("Vary"))
	}
}

func TestListingETagVariesByRenderInputs(t *testing.T) {
	etag := func(mut func(*config.Config)) string {
		f := newFixture(t, mut)
		rec := f.do("GET", "/iso/linux/a%20b/")
		if rec.Code != 200 {
			t.Fatalf("status %d", rec.Code)
		}
		return rec.Header().Get("Etag")
	}
	base := etag(func(*config.Config) {})
	for name, mut := range map[string]func(*config.Config){
		"site_name": func(c *config.Config) { c.SiteName = "Other Mirror" },
		"base_url":  func(c *config.Config) { c.BaseURL = "https://other.example.com" },
		"timezone":  func(c *config.Config) { c.Timezone = "Europe/Rome" },
	} {
		if got := etag(mut); got == base {
			t.Errorf("%s change did not change the ETag", name)
		}
	}
	if etag(func(*config.Config) {}) != base {
		t.Error("ETag is not stable across identical servers")
	}
}

func TestTitleIsolatesBidiNames(t *testing.T) {
	f := newFixture(t)
	if err := osMkdir(f.root + "/linux/evil\u202edir"); err != nil {
		t.Skip("filesystem rejects the name")
	}
	rec := f.do("GET", "/iso/linux/evil%E2%80%AEdir/")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	want := "<title>/ \u2068iso\u2069 / \u2068linux\u2069 / \u2068evildir\u2069 / — Test Mirror</title>"
	if !strings.Contains(rec.Body.String(), want) {
		t.Errorf("title lacks isolated segments; body title: %q", titleOf(rec.Body.String()))
	}
}

func titleOf(s string) string {
	i := strings.Index(s, "<title>")
	j := strings.Index(s, "</title>")
	if i < 0 || j < i {
		return ""
	}
	return s[i : j+8]
}

func osMkdir(p string) error { return os.Mkdir(p, 0o750) }

func TestTitleBidiControlsCannotEscapeIsolate(t *testing.T) {
	f := newFixture(t)
	if err := osMkdir(f.root + "/linux/a\u2069\u202eb"); err != nil {
		t.Skip("filesystem rejects the name")
	}
	rec := f.do("GET", "/iso/linux/a%E2%81%A9%E2%80%AEb/")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	want := "<title>/ \u2068iso\u2069 / \u2068linux\u2069 / \u2068ab\u2069 / — Test Mirror</title>"
	if got := titleOf(rec.Body.String()); !strings.Contains(got, want) {
		t.Errorf("title = %q, want it to contain %q", got, want)
	}
}

func TestNoVaryLanguageOnDownloadsAndStatic(t *testing.T) {
	f := newFixture(t) // language: auto
	css := f.s.assets.URL("app.css")
	for name, target := range map[string]string{"download": "/iso/linux/hello.txt", "static": css} {
		rec := f.do("GET", target, "Accept-Language", "it")
		if rec.Code != 200 {
			t.Fatalf("%s: status %d", name, rec.Code)
		}
		if hasVaryAL(rec.Header()) {
			t.Errorf("%s: Vary = %q, must not include Accept-Language", name, rec.Header().Values("Vary"))
		}
	}
}
