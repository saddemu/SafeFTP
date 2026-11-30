package server

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestClientIP(t *testing.T) {
	trusted, err := ParsePrefixes([]string{"172.30.53.1"})
	if err != nil {
		t.Fatal(err)
	}
	fn := NewClientIP(trusted)
	padded := strings.Repeat("x", 5000) + ", 198.51.100.7"
	trusted40 := strings.TrimSuffix(strings.Repeat("172.30.53.1, ", 40), ", ")

	tests := []struct {
		name   string
		remote string
		xff    []string
		cf     string
		want   string
	}{
		{"untrusted no xff", "203.0.113.5:1234", nil, "", "203.0.113.5"},
		{"untrusted ignores xff", "203.0.113.5:1234", []string{"198.51.100.7"}, "", "203.0.113.5"},
		{"trusted rightmost", "172.30.53.1:4000", []string{"203.0.113.9, 198.51.100.7"}, "", "198.51.100.7"},
		{"trusted skips trusted", "172.30.53.1:4000", []string{"198.51.100.7, 172.30.53.1"}, "", "198.51.100.7"},
		{"garbage", "172.30.53.1:4000", []string{"garbage"}, "", "172.30.53.1"},
		{"garbage after valid", "172.30.53.1:4000", []string{"198.51.100.7, garbage"}, "", "172.30.53.1"},
		{"empty xff", "172.30.53.1:4000", []string{""}, "", "172.30.53.1"},
		{"no xff", "172.30.53.1:4000", nil, "", "172.30.53.1"},
		{"multiple lines", "172.30.53.1:4000", []string{"203.0.113.9", "198.51.100.7"}, "", "198.51.100.7"},
		{"padded left", "172.30.53.1:4000", []string{padded}, "", "198.51.100.7"},
		{"garbage left", "172.30.53.1:4000", []string{"garbage, 198.51.100.7"}, "", "198.51.100.7"},
		{"40 trusted only", "172.30.53.1:4000", []string{trusted40}, "", "172.30.53.1"},
		{"cap before untrusted", "172.30.53.1:4000", []string{"198.51.100.7, " + trusted40}, "", "172.30.53.1"},
		{"zoned rightmost", "172.30.53.1:4000", []string{"198.51.100.7, fe80::1%eth0"}, "", "172.30.53.1"},
		{"zoned port rightmost", "172.30.53.1:4000", []string{"198.51.100.7, [fe80::1%eth0]:5"}, "", "172.30.53.1"},
		{"cf header ignored", "172.30.53.1:4000", nil, "198.51.100.8", "172.30.53.1"},
		{"xff with port", "172.30.53.1:4000", []string{"198.51.100.7:555"}, "", "198.51.100.7"},
		{"xff ipv6 port", "172.30.53.1:4000", []string{"[2001:db8::7]:555"}, "", "2001:db8::7"},
		{"xff 4in6", "172.30.53.1:4000", []string{"::ffff:198.51.100.7"}, "", "198.51.100.7"},
		{"all trusted", "172.30.53.1:4000", []string{"172.30.53.1, 172.30.53.1"}, "", "172.30.53.1"},
		{"ipv6 peer", "[2001:db8::1]:443", nil, "", "2001:db8::1"},
		{"4in6 peer trusted", "[::ffff:172.30.53.1]:1", []string{"198.51.100.7"}, "", "198.51.100.7"},
		{"bad remote", "nonsense", []string{"198.51.100.7"}, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{RemoteAddr: tc.remote, Header: http.Header{}}
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if tc.cf != "" {
				r.Header.Set("CF-Connecting-IP", tc.cf)
			}
			got := fn(r)
			var want netip.Addr
			if tc.want != "" {
				want = netip.MustParseAddr(tc.want)
			}
			if got != want {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestClientIPRanges(t *testing.T) {
	trusted, err := ParsePrefixes([]string{"172.30.53.0/24", "2001:db8:ffff::/48", "fe80::/10"})
	if err != nil {
		t.Fatal(err)
	}
	fn := NewClientIP(trusted)
	tests := []struct{ remote, xff, want string }{
		{"172.30.53.9:1", "198.51.100.7", "198.51.100.7"},
		{"[2001:db8:ffff::5]:1", "198.51.100.7", "198.51.100.7"},
		{"[2001:db8:fffe::5]:1", "198.51.100.7", "2001:db8:fffe::5"},
		{"[fe80::1%eth0]:1", "198.51.100.7", "198.51.100.7"},
	}
	for _, tc := range tests {
		r := &http.Request{RemoteAddr: tc.remote, Header: http.Header{"X-Forwarded-For": {tc.xff}}}
		if got := fn(r); got != netip.MustParseAddr(tc.want) {
			t.Errorf("%s: got %v want %s", tc.remote, got, tc.want)
		}
	}
}

func TestClientIPNoTrusted(t *testing.T) {
	fn := NewClientIP(nil)
	r := &http.Request{RemoteAddr: "172.30.53.1:1", Header: http.Header{"X-Forwarded-For": {"198.51.100.7"}}}
	if got := fn(r); got != netip.MustParseAddr("172.30.53.1") {
		t.Fatalf("got %v", got)
	}
}

func TestParsePrefixes(t *testing.T) {
	got, err := ParsePrefixes([]string{"172.30.53.0/24", "198.51.100.7", "2001:db8::1", "::ffff:192.0.2.0/120", "192.0.2.9/24"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"172.30.53.0/24", "198.51.100.7/32", "2001:db8::1/128", "192.0.2.0/24", "192.0.2.0/24"}
	if len(got) != len(want) {
		t.Fatalf("len %d", len(got))
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: got %v want %v", i, got[i], want[i])
		}
	}
	_, err = ParsePrefixes([]string{"192.0.2.0/24", "bad/value"})
	if err == nil || err.Error() != "invalid trusted_proxies entry 1" {
		t.Fatalf("err = %v", err)
	}
	if got, err := ParsePrefixes(nil); err != nil || len(got) != 0 {
		t.Fatalf("nil: %v %v", got, err)
	}
}

func TestAnonymizeIP(t *testing.T) {
	tests := []struct{ in, want string }{
		{"198.51.100.77", "198.51.100.0"},
		{"2001:db8:1:2::5", "2001:db8:1::"},
		{"::ffff:198.51.100.77", "198.51.100.0"},
	}
	for _, tc := range tests {
		if got := AnonymizeIP(netip.MustParseAddr(tc.in)); got != netip.MustParseAddr(tc.want) {
			t.Errorf("%s: got %v want %s", tc.in, got, tc.want)
		}
	}
	if got := AnonymizeIP(netip.Addr{}); got.IsValid() {
		t.Errorf("zero: got %v", got)
	}
}
