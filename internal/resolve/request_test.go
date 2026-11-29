package resolve

import (
	"bufio"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// readRequest parses a raw request line the way net/http's server does, so
// URL.RawPath is populated exactly as in production.
func readRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	raw := "GET " + target + " HTTP/1.1\r\nHost: files.example.com\r\n\r\n"
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadRequest(%q): %v", target, err)
	}
	return r
}

func TestRequestPath(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		want    string
		wantErr bool
	}{
		{name: "plain", target: "/a/b.iso", want: "/a/b.iso"},
		{name: "root", target: "/", want: "/"},
		{name: "encoded slash kept encoded", target: "/a%2Fb", want: "/a%2Fb"},
		{name: "encoded utf8", target: "/caf%C3%A9", want: "/caf%C3%A9"},
		{name: "lower hex kept", target: "/caf%c3%a9", want: "/caf%c3%a9"},
		{name: "encoded slash with raw quote", target: `/a%2Fb"`, wantErr: true},
		{name: "raw quote", target: `/a"`, wantErr: true},
		{name: "raw high byte", target: "/caf\xc3\xa9", wantErr: true},
		{name: "raw single high byte", target: "/a\xff", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := readRequest(t, tc.target)
			got, err := RequestPath(r)
			if tc.wantErr {
				if !errors.Is(err, ErrNotFound) || got != "" {
					t.Fatalf("RequestPath(%q) = %q, %v; want ErrNotFound", tc.target, got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("RequestPath(%q) = %q, %v; want %q", tc.target, got, err, tc.want)
			}
		})
	}
}

func TestRequestPathEncodedSlashNeverSeparates(t *testing.T) {
	// The reason RequestPath exists: EscapedPath re-escapes the decoded Path
	// when RawPath is not a valid encoding, turning %2F into a real "/".
	r := readRequest(t, `/a%2Fb"`)
	if strings.Count(r.URL.EscapedPath(), "/") != 2 {
		t.Skip("net/url no longer re-escapes; the guard is still harmless")
	}
	if _, err := RequestPath(r); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RequestPath = %v, want ErrNotFound", err)
	}
}

func TestRequestPathOddRequests(t *testing.T) {
	for name, r := range map[string]*http.Request{
		"nil request": nil,
		"nil url":     {},
		"opaque":      {URL: &url.URL{Scheme: "x", Opaque: "/a/b"}},
	} {
		if got, err := RequestPath(r); !errors.Is(err, ErrNotFound) || got != "" {
			t.Errorf("%s: RequestPath = %q, %v; want ErrNotFound", name, got, err)
		}
	}
}
