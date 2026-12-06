package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestContentDisposition(t *testing.T) {
	tests := []struct {
		name, want string
	}{
		{"a.iso", `attachment; filename="a.iso"; filename*=UTF-8''a.iso`},
		{"a b(1)+.iso", `attachment; filename="a b(1)+.iso"; filename*=UTF-8''a%20b%281%29+.iso`},
		{"café.iso", `attachment; filename="caf_.iso"; filename*=UTF-8''caf%C3%A9.iso`},
		{`a"b.iso`, `attachment; filename="a_b.iso"; filename*=UTF-8''a%22b.iso`},
		{`a\b.iso`, `attachment; filename="a_b.iso"; filename*=UTF-8''a%5Cb.iso`},
		{"<script>.iso", `attachment; filename="_script_.iso"; filename*=UTF-8''%3Cscript%3E.iso`},
		{"invoice\u202eexe.pdf", `attachment; filename="invoice_exe.pdf"; filename*=UTF-8''invoice%E2%80%AEexe.pdf`},
		{"!#$&^`|~'*%;", `attachment; filename="____________"; filename*=UTF-8''!#$&^` + "`" + `|~%27%2A%25%3B`},
		{"", `attachment; filename="download"; filename*=UTF-8''download`},
	}
	for _, tt := range tests {
		got := ContentDisposition(tt.name)
		if got != tt.want {
			t.Errorf("ContentDisposition(%q)\n got %s\nwant %s", tt.name, got, tt.want)
		}
		checkDispositionSafe(t, tt.name, got)
	}
}

func checkDispositionSafe(t testing.TB, in, got string) {
	t.Helper()
	for i := 0; i < len(got); i++ {
		if got[i] == '\r' || got[i] == '\n' || got[i] == 0 || got[i] >= 0x80 {
			t.Fatalf("input %q: unsafe byte %#x in %q", in, got[i], got)
		}
	}
	const pre = `attachment; filename="`
	if !strings.HasPrefix(got, pre) {
		t.Fatalf("input %q: bad prefix %q", in, got)
	}
	rest := got[len(pre):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatalf("input %q: unterminated fallback %q", in, got)
	}
	if strings.ContainsAny(rest[:end], `\"`) {
		t.Fatalf("input %q: bad fallback in %q", in, got)
	}
	if !strings.HasPrefix(rest[end:], `"; filename*=UTF-8''`) {
		t.Fatalf("input %q: bad star part %q", in, got)
	}
}

type plainInfo struct {
	fs.FileInfo
	size  int64
	mtime time.Time
	sys   any
}

func (p plainInfo) Size() int64        { return p.size }
func (p plainInfo) ModTime() time.Time { return p.mtime }
func (p plainInfo) Sys() any           { return p.sys }

var etagRE = regexp.MustCompile(`^"[A-Za-z0-9_-]{22}"$`)

var (
	testKeyA = []byte("0123456789abcdef0123456789abcdef")
	testKeyB = []byte("fedcba9876543210fedcba9876543210")
)

func TestStrongETag(t *testing.T) {
	mt := time.Unix(1700000000, 123456789)
	base := plainInfo{size: 100, mtime: mt, sys: statWith(1, 2)}
	tag := StrongETag(testKeyA, base)
	if !etagRE.MatchString(tag) {
		t.Fatalf("bad format %q", tag)
	}
	if StrongETag(testKeyA, base) != tag {
		t.Fatal("not stable")
	}
	size := base
	size.size = 101
	mtime := base
	mtime.mtime = mt.Add(time.Nanosecond)
	if StrongETag(testKeyA, size) == tag || StrongETag(testKeyA, mtime) == tag {
		t.Fatal("size/mtime change must change tag")
	}
	nosys := plainInfo{size: 100, mtime: mt}
	nt := StrongETag(testKeyA, nosys)
	if !etagRE.MatchString(nt) {
		t.Fatalf("bad no-sys tag %q", nt)
	}
	if StrongETag(testKeyA, plainInfo{size: 100, mtime: mt}) != nt {
		t.Fatal("no-sys not stable")
	}
	if StrongETag(testKeyA, plainInfo{size: 101, mtime: mt}) == nt {
		t.Fatal("no-sys size change ignored")
	}
}

// TestStrongETagKeyedNoDevice (L-01): the tag is keyed, so a client cannot
// brute-force the inode from it, and the device is not an input, so a
// remount does not change it.
func TestStrongETagKeyedNoDevice(t *testing.T) {
	const ino = 123456789
	mk := func(key []byte, dev, ino uint64) string {
		return StrongETag(key, plainInfo{size: 5, mtime: time.Unix(1, 1), sys: statWith(dev, ino)})
	}
	base := mk(testKeyA, 1, ino)
	if mk(testKeyA, 1, ino+1) == base {
		t.Fatal("inode change must change tag")
	}
	if mk(testKeyA, 2, ino) != base {
		t.Fatal("device change must not change tag (remounts)")
	}
	if mk(testKeyA, 1, ino) != base {
		t.Fatal("not stable")
	}
	if mk(testKeyB, 1, ino) == base {
		t.Fatal("another key must give another tag")
	}
	// The old unkeyed derivation, which a client could invert by brute force.
	if base == unkeyedETag(1, ino, 5, uint64(time.Unix(1, 1).UnixNano())) {
		t.Fatal("tag is the unkeyed hash of the stat tuple")
	}
}

// unkeyedETag is the pre-L-01 derivation, kept only to prove it is gone.
func unkeyedETag(dev, ino, size, mtimeNS uint64) string {
	var buf [32]byte
	binary.BigEndian.PutUint64(buf[0:], dev)
	binary.BigEndian.PutUint64(buf[8:], ino)
	binary.BigEndian.PutUint64(buf[16:], size)
	binary.BigEndian.PutUint64(buf[24:], mtimeNS)
	sum := sha256.Sum256(buf[:])
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:])[:22] + `"`
}

func TestRangesAcceptable(t *testing.T) {
	nine := "bytes="
	var parts []string
	for i := 0; i < 9; i++ {
		parts = append(parts, strconv.Itoa(i*10)+"-"+strconv.Itoa(i*10+5))
	}
	nine += strings.Join(parts, ",")
	eight := "bytes=" + strings.Join(parts[:8], ",")
	tests := []struct {
		name, h string
		want    bool
	}{
		{"empty", "", true},
		{"single", "bytes=0-99", true},
		{"two sorted", "bytes=0-99,200-299", true},
		{"two with spaces", "bytes=0-99, 200-299", true},
		{"adjacent", "bytes=0-99,100-199", true},
		{"eight", eight, true},
		{"nine", nine, false},
		{"overlap", "bytes=0-99,50-149", false},
		{"same end start", "bytes=0-99,99-150", false},
		{"unsorted", "bytes=200-299,0-99", false},
		{"suffix", "bytes=-500", true},
		// A zero-length suffix is unsatisfiable (RFC 9110 14.1.3); Go's
		// ServeContent would answer 206 with "bytes N-(N-1)/N".
		{"zero suffix", "bytes=-0", false},
		{"zero suffix padded", "bytes= -000 ", false},
		{"zero suffix in list", "bytes=0-0,-0", false},
		// Go's parseRange uses strconv.ParseInt, which takes one leading
		// '+': the guard must read "+N" the same way or "-+0" slips through
		// as a "single unparseable" spec and ServeContent sends 206.
		{"plus zero suffix", "bytes=-+0", false},
		{"plus zero suffix padded", "bytes= -+00", false},
		{"plus suffix", "bytes=-+5", true},
		{"plus single", "bytes=+0-+0", true},
		{"plus open", "bytes=+5-", true},
		{"plus sorted pair", "bytes=+0-+1,+3-+4", true},
		{"plus overlap", "bytes=+0-+10,+5-+15", false},
		{"double plus single", "bytes=-++0", true},
		{"double plus in list", "bytes=0-1,++3-4", false},
		{"lone plus in list", "bytes=0-1,+-4", false},
		// parseRange trims CR and LF as well (textproto.TrimString).
		{"cr zero suffix", "bytes=-\r0", false},
		{"lf around zero suffix", "bytes=\n-0\n", false},
		{"cr sorted pair", "bytes=0-1,\r3-4", true},
		{"open", "bytes=100-", true},
		{"suffix mixed after", "bytes=0-99,-500", false},
		{"suffix mixed before", "bytes=-500,0-99", false},
		{"two suffixes", "bytes=-5,-6", false},
		{"open then more", "bytes=100-,200-299", false},
		{"open last", "bytes=0-99,200-", true},
		{"other unit", "items=0-1", true},
		{"unit case", "BYTES=0-99,50-149", false},
		{"malformed", "bytes=abc", true},
		{"malformed in list", "bytes=0-99,xyz,50-60", false},
		{"reversed single", "bytes=99-0", true},
		{"empty spec legal", "bytes=0-99,,200-299", true},
		{"ows legal", "bytes=0-99, 200-299", true},
		{"poc ws before dash", many("0 -0", 150), false},
		{"poc plus", many("+0-+0", 150), false},
		{"poc tab", many("0-\t0", 150), false},
		{"poc start beyond size", many("0-0", 120) + ",99999-x", false},
		{"poc empty specs", "bytes=0-0,,0-0,,0-0", false},
		{"poc reversed beyond size", "bytes=0-0,0-0,5000-1", false},
		{"ws around dash sorted", "bytes=0 - 9, 20 - 29", true},
		{"huge number", "bytes=0-99999999999999999999999", true},
		{"too long", "bytes=0-1" + strings.Repeat(",", 1100), false},
		{"exactly 1024", "bytes=0-" + strings.Repeat("9", 1024-8), true},
		{"1025", "bytes=0-" + strings.Repeat("9", 1025-8), false},
	}
	for _, tt := range tests {
		if got := RangesAcceptable(tt.h, 8); got != tt.want {
			t.Errorf("%s: RangesAcceptable(%.60q) = %v, want %v", tt.name, tt.h, got, tt.want)
		}
	}
}

func many(spec string, n int) string {
	p := make([]string, n)
	for i := range p {
		p[i] = spec
	}
	return "bytes=" + strings.Join(p, ",")
}
