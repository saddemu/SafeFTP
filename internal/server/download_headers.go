package server

import (
	"io/fs"
	"strconv"
	"strings"

	"github.com/saddemu/safeftp/internal/fsid"
)

// maxRangeHeaderLen caps the Range header we are willing to parse.
const maxRangeHeaderLen = 1024

// rangeBlanks are the bytes Go's parseRange trims (textproto.TrimString).
// CR and LF cannot arrive in a header value over the wire, but the guard
// must read every header exactly as ServeContent does.
const rangeBlanks = " \t\r\n"

const hexUpper = "0123456789ABCDEF"

// ContentDisposition builds an attachment Content-Disposition header value
// for an arbitrary file name. It is safe on any input (quotes, control
// characters, bidi controls, invalid UTF-8): the result is pure ASCII, with
// an ASCII fallback filename and an RFC 5987/6266 filename* percent-encoded
// form. An empty name (which upstream filtering should never pass) yields
// "download" for both forms.
func ContentDisposition(name string) string {
	if name == "" {
		name = "download"
	}
	var fb strings.Builder
	for _, r := range name { // invalid UTF-8 yields U+FFFD, one rune per bad byte
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == ' ', r == '(', r == ')', r == '+', r == '-':
			fb.WriteRune(r)
		default:
			fb.WriteByte('_')
		}
	}
	var star strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if isAttrChar(c) {
			star.WriteByte(c)
			continue
		}
		star.WriteByte('%')
		star.WriteByte(hexUpper[c>>4])
		star.WriteByte(hexUpper[c&0x0f])
	}
	return `attachment; filename="` + fb.String() + `"; filename*=UTF-8''` + star.String()
}

// isAttrChar reports whether c is an RFC 5987 attr-char:
// ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~".
func isAttrChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$&+-.^_`|~", c) >= 0
}

// RangesAcceptable reports whether a Range header is safe to hand to
// http.ServeContent; false means the caller must answer 416. It stops
// multi-range amplification (many or overlapping ranges) before any
// bytes are served. Go's parseRange is more lenient than a strict
// parser (it skips empty specs, trims blanks around start and end, and
// skips start>=size specs before parsing the end), so any header with
// several specs that we cannot fully understand is refused. Rules:
//   - empty header: true.
//   - header longer than 1024 bytes: false.
//   - unit other than "bytes=" (case-insensitive): true; Go's parseRange
//     rejects it and ServeContent answers 416 without a body.
//   - the spec count is the number of commas plus one (empty specs
//     included, fail closed); more than maxRanges: false. This runs
//     before any parsing.
//   - specs are split on ",", blanks (space, tab, CR, LF, as Go's
//     textproto.TrimString) trimmed around each
//     spec and around start and end; empty specs are skipped.
//   - a position is decimal digits with one optional leading "+", as
//     strconv.ParseInt (and so ServeContent) reads it.
//   - a single unparseable spec: true (cannot amplify, ServeContent
//     answers 416). With more than one spec, any unparseable spec: false.
//   - a suffix spec ("-N") is acceptable only as the sole spec, and
//     never with N = 0: "-0" is unsatisfiable (RFC 9110 14.1.3) but
//     ServeContent would answer 206 with "Content-Range: bytes N-(N-1)/N".
//   - an open spec ("N-") is acceptable only as the last spec.
//   - otherwise each spec's start must be greater than the previous
//     spec's end (sorted, non-overlapping; adjacent ranges are fine).
func RangesAcceptable(header string, maxRanges int) bool {
	if header == "" {
		return true
	}
	if len(header) > maxRangeHeaderLen {
		return false
	}
	unit, specs, ok := strings.Cut(header, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(unit), "bytes") {
		return true
	}
	count := strings.Count(specs, ",") + 1
	if count > maxRanges {
		return false
	}
	parsed, ok := parseRangeSpecs(specs)
	if !ok {
		return count == 1
	}
	if len(parsed) == 1 && parsed[0].suffix && parsed[0].end == 0 {
		return false
	}
	if len(parsed) <= 1 {
		return true
	}
	var prevEnd int64 = -1
	for i, r := range parsed {
		if r.suffix {
			return false
		}
		if r.start <= prevEnd {
			return false
		}
		if r.open {
			if i != len(parsed)-1 {
				return false
			}
			continue
		}
		prevEnd = r.end
	}
	return true
}

type byteRange struct {
	start, end   int64
	suffix, open bool
}

// parseRangeSpecs parses the part after "bytes=", skipping empty specs.
// ok is false if any non-empty spec is malformed.
func parseRangeSpecs(s string) ([]byteRange, bool) {
	var out []byteRange
	for _, part := range strings.Split(s, ",") {
		part = strings.Trim(part, rangeBlanks)
		if part == "" {
			continue
		}
		a, b, found := strings.Cut(part, "-")
		if !found {
			return nil, false
		}
		a, b = strings.Trim(a, rangeBlanks), strings.Trim(b, rangeBlanks)
		switch {
		case a == "":
			n, ok := parseDigits(b)
			if !ok {
				return nil, false
			}
			out = append(out, byteRange{end: n, suffix: true})
		case b == "":
			st, ok := parseDigits(a)
			if !ok {
				return nil, false
			}
			out = append(out, byteRange{start: st, open: true})
		default:
			st, ok1 := parseDigits(a)
			en, ok2 := parseDigits(b)
			if !ok1 || !ok2 || en < st {
				return nil, false
			}
			out = append(out, byteRange{start: st, end: en})
		}
	}
	return out, true
}

// parseDigits reads a byte position like Go's parseRange does
// (strconv.ParseInt, base 10): one optional leading '+', then decimal
// digits. A position ServeContent understands must never look
// unparseable here, or "-+0" would pass as a single unparseable spec.
// '-' is not accepted: ServeContent rejects negative positions itself.
func parseDigits(s string) (int64, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// StrongETag returns a strong validator that stays stable for a file's
// lifetime: base64url(HMAC-SHA-256(key, ino|size|mtime_ns))[:22] in quotes.
// The stat identity comes from fsid (size and mtime only where the platform
// has no inode); the device is not an input.
func StrongETag(key []byte, fi fs.FileInfo) string {
	id := fsid.Of(fi)
	// Wraparound of negative values is harmless: only a fixed encoding is needed.
	return etagFor(key, id.Ino, uint64(id.Size), uint64(id.MtimeNS)) //nolint:gosec // fixed encoding only
}
