package server

import "testing"

func TestNegotiateEncoding(t *testing.T) {
	tests := []struct{ header, want string }{
		{"", ""},
		{"gzip", "gzip"},
		{"br, gzip", "br"},
		{"gzip, br;q=0", "gzip"},
		{"*", "br"},
		{"*;q=0", ""},
		{"*;q=0, gzip", "gzip"},
		{"br;q=0, *", "gzip"},
		{"gzip;q=0", ""},
		{"GZIP", "gzip"},
		{"gzip;q=0.000", ""},
		{"gzip;q=abc", ""},
		{"identity;q=0", ""},
		{"gzip;level=5", "gzip"},
		{"gzip;q=0.5, br;q=0.1", "br"}, // server preference order, not client weights
		{" gzip ; q=1 ", "gzip"},
		{"deflate", ""},
		{"gzip;q=0, gzip", ""},
		{"br;q=0, br, gzip", "gzip"},
		{"br;q=0, br", ""},
		{"*;q=0, *", ""},
		{"gzip, gzip;q=0", ""},
		{"gzip;q=.5", ""},
		{"gzip;q=1e0", ""},
		{"gzip;q=+1", ""},
		{"gzip;q=0.0001", ""},
		{"gzip;q=1.000", "gzip"},
		{"gzip;q=0.5", "gzip"},
		{"gzip;q=1.001", ""},
		{"gzip;q=0x1p-1", ""},
	}
	for _, tc := range tests {
		if got := negotiateEncoding(tc.header, "br", "gzip"); got != tc.want {
			t.Errorf("negotiateEncoding(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}
