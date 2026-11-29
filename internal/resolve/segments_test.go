package resolve

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Built from code points so formatters cannot rewrite them into literals.
var (
	rlo         = string(rune(0x202e)) // right-to-left override
	fwDot       = string(rune(0xff0e))
	fwSlash     = string(rune(0xff0f))
	fwBackslash = string(rune(0xff3c))
	nfdCafe     = "cafe" + string(rune(0x301)) // "café" in NFD: e + combining acute
	nfcCafe     = "caf" + string(rune(0xe9))   // "café" in NFC
)

// repeatSeg returns n copies of 'x'.
func repeatSeg(n int) string { return strings.Repeat("x", n) }

// segsOf builds "/" + n segments of size bytes each, joined by "/".
func segsOf(n, size int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = repeatSeg(size)
	}
	return "/" + strings.Join(parts, "/")
}

type splitCase struct {
	name      string
	in        string
	want      []string
	wantSlash bool
	wantErr   bool
}

// splitCases is shared by TestSplitEscaped and the fuzz seed corpus.
var splitCases = []splitCase{
	// Accepted.
	{name: "root", in: "/", want: nil, wantSlash: true},
	{name: "three segments", in: "/iso/linux/a.iso", want: []string{"iso", "linux", "a.iso"}},
	{name: "trailing slash", in: "/iso/linux/sub/", want: []string{"iso", "linux", "sub"}, wantSlash: true},
	{name: "single segment", in: "/iso", want: []string{"iso"}},
	{name: "utf8 upper hex", in: "/m/f/caf%C3%A9.iso", want: []string{"m", "f", nfcCafe + ".iso"}},
	{name: "utf8 lower hex", in: "/m/f/caf%c3%a9.iso", want: []string{"m", "f", nfcCafe + ".iso"}},
	{name: "plus and space", in: "/m/f/a+b%20c.iso", want: []string{"m", "f", "a+b c.iso"}},
	{name: "angle brackets", in: "/m/f/%3Cscript%3E", want: []string{"m", "f", "<script>"}},
	{name: "percent", in: "/m/f/%25", want: []string{"m", "f", "%"}},
	{name: "double encoded stays literal", in: "/m/f/%252e%252e", want: []string{"m", "f", "%2e%2e"}},
	{name: "hidden accepted here", in: "/.hidden", want: []string{".hidden"}}, // hidden patterns are Task 7's job, not rejected by SplitEscaped
	{name: "hidden inside path", in: "/a/b/.hidden", want: []string{"a", "b", ".hidden"}},
	{name: "triple dot", in: "/a/...", want: []string{"a", "..."}},
	{name: "dot prefix name", in: "/a/..b", want: []string{"a", "..b"}},
	{name: "quote", in: "/a/%22", want: []string{"a", `"`}},
	{name: "bidi override served", in: "/a/inv%E2%80%AEexe.pdf", want: []string{"a", "inv" + rlo + "exe.pdf"}},
	{name: "255 byte segment", in: "/" + repeatSeg(255), want: []string{repeatSeg(255)}},
	{name: "4096 decoded bytes", in: segsOf(16, 255) + "/" + repeatSeg(16), want: append(rep(16, repeatSeg(255)), repeatSeg(16))},
	{name: "decoded sum excludes separators", in: segsOf(17, 240) + "/" + repeatSeg(16), want: append(rep(17, repeatSeg(240)), repeatSeg(16))},

	// Rejected.
	{name: "empty", in: "", wantErr: true},
	{name: "no leading slash", in: "iso/x", wantErr: true},
	{name: "double leading slash", in: "//etc/passwd", wantErr: true},
	{name: "empty middle segment", in: "/a//b", wantErr: true},
	{name: "dotdot", in: "/..", wantErr: true},
	{name: "dotdot middle", in: "/a/../b", wantErr: true},
	{name: "dot middle", in: "/a/./b", wantErr: true},
	{name: "encoded dotdot", in: "/a/%2e%2e/b", wantErr: true},
	{name: "mixed case encoded dotdot", in: "/a/%2E%2e/b", wantErr: true},
	{name: "encoded dot", in: "/a/%2e/b", wantErr: true},
	{name: "encoded slash segment", in: "/a/%2f/b", wantErr: true},
	{name: "encoded slash inside", in: "/a/b%2Fc", wantErr: true},
	{name: "encoded backslash", in: "/a/%5c", wantErr: true},
	{name: "encoded backslash inside", in: "/a/b%5Cc", wantErr: true},
	{name: "raw backslash", in: `/a/b\c`, wantErr: true},
	{name: "nul", in: "/a/%00", wantErr: true},
	{name: "nul inside", in: "/a/b%00.iso", wantErr: true},
	{name: "invalid utf8", in: "/a/%ff", wantErr: true},
	{name: "overlong dots", in: "/a/%c0%ae%c0%ae", wantErr: true},
	{name: "one dot leader x2 nfkc dotdot", in: "/a/%E2%80%A4%E2%80%A4", wantErr: true},
	{name: "fullwidth dotdot", in: "/a/%EF%BC%8E%EF%BC%8E", wantErr: true},
	{name: "fullwidth dot", in: "/a/%EF%BC%8E", wantErr: true},
	{name: "two dot leader nfkc dotdot", in: "/a/%E2%80%A5", wantErr: true},
	{name: "lone percent", in: "/a/%", wantErr: true},
	{name: "dotdot then encoded slash", in: "/a/..%2F", wantErr: true},
	{name: "encoded dotdot then trailing slash", in: "/a/%2e%2e/", wantErr: true},
	{name: "fullwidth solidus", in: "/a/%EF%BC%8F", wantErr: true},
	{name: "fullwidth reverse solidus", in: "/a/%EF%BC%BC", wantErr: true},
	{name: "crlf", in: "/a/%0d%0a", wantErr: true},
	{name: "tab", in: "/a/%09", wantErr: true},
	{name: "del", in: "/a/%7f", wantErr: true},
	{name: "c1 nel", in: "/a/%c2%85", wantErr: true},
	{name: "bad escape zz", in: "/a/%zz", wantErr: true},
	{name: "truncated escape", in: "/a/%2", wantErr: true},
	{name: "256 byte segment", in: "/" + repeatSeg(256), wantErr: true},
	{name: "4097 decoded bytes", in: segsOf(16, 255) + "/" + repeatSeg(17), wantErr: true},
	{name: "raw 12289 bytes", in: "/" + repeatSeg(12288), wantErr: true},
	{name: "raw 12289 many segments", in: "/" + strings.Repeat("a/", 6144), wantErr: true},
	{name: "empty before trailing slash", in: "/a//", wantErr: true},
}

func rep(n int, s string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func TestSplitEscaped(t *testing.T) {
	if len(splitCases) < 40 {
		t.Fatalf("need at least 40 rows, have %d", len(splitCases))
	}
	for _, tc := range splitCases {
		t.Run(tc.name, func(t *testing.T) {
			got, slash, err := SplitEscaped(tc.in)
			if tc.wantErr {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("SplitEscaped(%q) err = %v, want ErrNotFound", abbrev(tc.in), err)
				}
				if got != nil || slash {
					t.Fatalf("SplitEscaped(%q) on error returned (%v, %v), want (nil, false)", abbrev(tc.in), got, slash)
				}
				return
			}
			if err != nil {
				t.Fatalf("SplitEscaped(%q) unexpected error: %v", abbrev(tc.in), err)
			}
			if slash != tc.wantSlash {
				t.Errorf("trailingSlash = %v, want %v", slash, tc.wantSlash)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("segments = %q, want %q", abbrevAll(got), abbrevAll(tc.want))
			}
		})
	}
}

func abbrev(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

func abbrevAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = abbrev(s)
	}
	return out
}

func TestSplitEscapedRawLengthBoundary(t *testing.T) {
	// All-percent-encoded 255-byte raw segments (85 decoded bytes each), so only
	// the raw-length check can trip: 1 + 47*(255+1) + 255 = 12288 raw bytes.
	unit := strings.Repeat("%41", 85)
	at := "/" + strings.Repeat(unit+"/", 47) + unit
	if len(at) != 12288 {
		t.Fatalf("test bug: len = %d", len(at))
	}
	if _, _, err := SplitEscaped(at); err != nil {
		t.Fatalf("raw length 12288 rejected: %v", err)
	}
	if _, _, err := SplitEscaped(at + "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("raw length 12289 accepted: %v", err)
	}
}

func TestSplitEscapedDecodedLengthBoundary(t *testing.T) {
	ok := segsOf(16, 255) + "/" + repeatSeg(16) // 4080 + 16 = 4096
	got, _, err := SplitEscaped(ok)
	if err != nil {
		t.Fatalf("4096 decoded bytes rejected: %v", err)
	}
	total := 0
	for _, s := range got {
		total += len(s)
	}
	if total != 4096 {
		t.Fatalf("test bug: total = %d", total)
	}
	bad := segsOf(16, 255) + "/" + repeatSeg(17)
	if _, _, err := SplitEscaped(bad); !errors.Is(err, ErrNotFound) {
		t.Fatalf("4097 decoded bytes accepted: %v", err)
	}
}

func TestSplitEscapedErrorLeaksNoInput(t *testing.T) {
	const marker = "SECRETMARKER"
	for _, in := range []string{"/" + marker + "/%00", "/" + marker + "/%zz", marker, "/" + marker + "//x", "/" + marker + "/.."} {
		_, _, err := SplitEscaped(in)
		if err == nil {
			t.Fatalf("%q accepted", in)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("error text leaks input: %q", err.Error())
		}
	}
}

func TestSafeName(t *testing.T) {
	accept := map[string]string{
		"quote":      `a"b`,
		"script":     "<script>",
		"bidi":       "invoice" + rlo + "exe.pdf",
		"nfd":        nfdCafe,
		"plus space": "a+b c",
		"hidden":     ".hidden",
	}
	for n, s := range accept {
		if !SafeName(s) {
			t.Errorf("SafeName(%s = %q) = false, want true", n, s)
		}
	}
	reject := map[string]string{
		"lf":      "a\nb",
		"cr":      "a\rb",
		"bslash":  `a\b`,
		"utf8":    "a\xffb",
		"dot":     ".",
		"dotdot":  "..",
		"empty":   "",
		"slash":   "a/b",
		"nul":     "a\x00b",
		"del":     "a\x7fb",
		"c1":      "a\u0085b",
		"long":    repeatSeg(256),
		"fw dot":  fwDot + fwDot,
		"fw slsh": "a" + fwSlash + "b",
		"fw bsl":  "a" + fwBackslash + "b",
	}
	for n, s := range reject {
		if SafeName(s) {
			t.Errorf("SafeName(%s = %q) = true, want false", n, abbrev(s))
		}
	}
	if !SafeName(repeatSeg(255)) {
		t.Error("255-byte name rejected")
	}
}
