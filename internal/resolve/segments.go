// Package resolve turns an untrusted raw URL path into validated path
// segments. It is the path-traversal defence of SafeFTP: every failure is
// reported as ErrNotFound and error text never contains input bytes.
package resolve

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Limits (see docs/architecture.md section 3.3).
const (
	maxRawPath     = 12288 // raw escaped path, bytes
	maxDecodedPath = 4096  // sum of decoded segment byte lengths
	maxSegment     = 255   // one decoded segment, bytes
)

// ErrNotFound is the single error returned for every resolution failure.
var ErrNotFound = errors.New("not found")

func notFound(reason string) error {
	return fmt.Errorf("%w: %s", ErrNotFound, reason)
}

// SplitEscaped splits the raw (still percent-encoded) URL path, as returned by
// r.URL.EscapedPath(), into decoded segments. The leading "/" is required. A
// trailing slash is reported through trailingSlash and is not an empty
// segment, so "/" yields (nil, true, nil).
//
// Splitting happens before decoding, so an encoded slash can never create a
// separator, and each segment is decoded exactly once. The decoded total is
// the sum of the segment byte lengths (separators are not counted). Hidden
// names (leading ".") are not rejected here.
//
// On error the result is (nil, false, err) and errors.Is(err, ErrNotFound)
// holds.
func SplitEscaped(escaped string) (segs []string, trailingSlash bool, err error) {
	if len(escaped) > maxRawPath {
		return nil, false, notFound("path too long")
	}
	if escaped == "" || escaped[0] != '/' {
		return nil, false, notFound("missing leading slash")
	}
	rest := escaped[1:]
	if rest == "" {
		return nil, true, nil
	}
	parts := strings.Split(rest, "/")
	if parts[len(parts)-1] == "" {
		trailingSlash = true
		parts = parts[:len(parts)-1]
	}
	segs = make([]string, 0, len(parts))
	total := 0
	for _, p := range parts {
		if p == "" {
			return nil, false, notFound("empty segment")
		}
		seg, uerr := url.PathUnescape(p) // decode exactly once
		if uerr != nil {
			return nil, false, notFound("bad escape")
		}
		if !ValidSegment(seg) {
			return nil, false, notFound("invalid segment")
		}
		total += len(seg)
		if total > maxDecodedPath {
			return nil, false, notFound("decoded path too long")
		}
		segs = append(segs, seg)
	}
	return segs, trailingSlash, nil
}

// ValidSegment reports whether a decoded path segment is acceptable. It
// applies no hidden-pattern logic. It never panics.
func ValidSegment(seg string) bool {
	if len(seg) == 0 || len(seg) > maxSegment {
		return false
	}
	if seg == "." || seg == ".." {
		return false
	}
	if !utf8.ValidString(seg) {
		return false
	}
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '/' || r == '\\' {
			return false // C0, DEL, C1 controls (incl. NUL), separators
		}
	}
	// Compatibility forms (fullwidth, one-dot leader, ...) must not become a
	// dot-segment or a separator. The normalised string is used for this
	// check only; callers keep the original bytes.
	n := norm.NFKC.String(seg)
	if n == "." || n == ".." || strings.ContainsAny(n, `/\`) {
		return false
	}
	return true
}

// SafeName reports whether an on-disk file name can be served and listed.
// The rules are those of ValidSegment; the separate name keeps listing and
// search code readable.
func SafeName(name string) bool {
	return ValidSegment(name)
}
