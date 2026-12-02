package i18n

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var placeholder = regexp.MustCompile(`\{\d+\}`)

func placeholders(s string) map[string]bool {
	out := map[string]bool{}
	for _, m := range placeholder.FindAllString(s, -1) {
		out[m] = true
	}
	return out
}

func TestKeyParity(t *testing.T) {
	en, it := catalogs[En].msgs, catalogs[It].msgs
	for k, v := range en {
		w, ok := it[k]
		if !ok {
			t.Errorf("key %q missing in it", k)
			continue
		}
		if v == "" || w == "" {
			t.Errorf("key %q has an empty value", k)
		}
		pe, pi := placeholders(v), placeholders(w)
		if len(pe) != len(pi) {
			t.Errorf("key %q placeholder mismatch: %v vs %v", k, pe, pi)
		}
		for p := range pe {
			if !pi[p] {
				t.Errorf("key %q: placeholder %s missing in it", k, p)
			}
		}
	}
	for k := range it {
		if _, ok := en[k]; !ok {
			t.Errorf("key %q missing in en", k)
		}
	}
	if len(en) != 51 {
		t.Errorf("unexpected key count %d", len(en))
	}
}

func TestNegotiate(t *testing.T) {
	tests := []struct {
		name, configured, header string
		want                     Lang
	}{
		{"configured en wins", "en", "it", En},
		{"configured it wins", "it", "en", It},
		{"auto empty", "auto", "", En},
		{"auto it-CH", "auto", "it-CH,it;q=0.9", It},
		{"auto uppercase", "auto", "IT", It},
		{"auto mixed case region", "auto", "IT-ch", It},
		{"auto fr then it", "auto", "fr, it;q=0.5", It},
		{"auto it refused", "auto", "it;q=0, en", En},
		{"auto wildcard", "auto", "*", En},
		{"auto garbage", "auto", "garbage;;;q=x", En},
		{"auto oversized drops it", "auto", strings.Repeat("x-", 5000) + ", it", En},
		{"auto many commas", "auto", "it" + strings.Repeat(",", 300), It},
		{"auto it after 256 bytes", "auto", strings.Repeat(",", 300) + "it", En},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Negotiate(tc.configured, tc.header); got != tc.want {
				t.Fatalf("Negotiate(%q, %.30q) = %q, want %q", tc.configured, tc.header, got, tc.want)
			}
		})
	}
}

func TestFor(t *testing.T) {
	if For(It).Lang() != It || For(En).Lang() != En {
		t.Fatal("For must return the requested catalog")
	}
	if For("xx").Lang() != En {
		t.Fatal("unknown language must fall back to English")
	}
}

func TestT(t *testing.T) {
	if got := For(En).T("page.of", 2, 7); got != "Page 2 of 7" {
		t.Fatalf("got %q", got)
	}
	if got := For(It).T("page.of", 2, 7); got != "Pagina 2 di 7" {
		t.Fatalf("got %q", got)
	}
	if got := For(En).T("nope"); got != "!nope!" {
		t.Fatalf("got %q", got)
	}
	if got := For(En).T("badge"); got != "read-only" {
		t.Fatalf("got %q", got)
	}
}

func TestN(t *testing.T) {
	for _, tc := range []struct {
		l    Lang
		n    int
		want string
	}{
		{En, 1, "1 item"}, {En, 0, "0 items"}, {It, 1, "1 elemento"}, {It, 3, "3 elementi"},
	} {
		if got := For(tc.l).N("items", tc.n); got != tc.want {
			t.Errorf("N(%s,%d) = %q, want %q", tc.l, tc.n, got, tc.want)
		}
	}
}

func TestDate(t *testing.T) {
	// A fixed offset, so the test never depends on installed tzdata.
	loc := time.FixedZone("CET", 3600)
	ts := time.Date(2026, 11, 30, 13, 5, 0, 0, time.UTC)
	if got := For(En).Date(ts, loc); got != "30 Nov 2026 14:05" {
		t.Fatalf("en: %q", got)
	}
	if got := For(It).Date(ts, loc); got != "30 nov 2026 14:05" {
		t.Fatalf("it: %q", got)
	}
	if got := For(En).Date(time.Time{}, loc); got != "" {
		t.Fatalf("zero: %q", got)
	}
	// A nil location means UTC, whatever zone the instant carries.
	local := ts.In(loc)
	if got := For(En).Date(local, nil); got != "30 Nov 2026 13:05" {
		t.Fatalf("nil loc: %q", got)
	}
}
