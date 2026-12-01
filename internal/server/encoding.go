package server

import "strings"

// negotiateEncoding picks a content coding per RFC 9110 section 12.5.3. It
// returns the first offer, in server preference order, the client accepts
// with q > 0; an explicit token beats "*". It returns "" for identity,
// including when nothing acceptable is left. A malformed parameter counts
// as q=1 for its token; a malformed q value counts as q=0.
func negotiateEncoding(header string, offers ...string) string {
	explicit := map[string]bool{} // token -> acceptable
	star, haveStar := false, false
	for _, item := range strings.Split(header, ",") {
		tok, params, _ := strings.Cut(item, ";")
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" {
			continue
		}
		ok := acceptable(params)
		// A refusal is sticky: a later entry for the same token (or "*")
		// cannot re-enable what the client already refused.
		if tok == "*" {
			star, haveStar = ok && (!haveStar || star), true
		} else if prev, seen := explicit[tok]; seen {
			explicit[tok] = prev && ok
		} else {
			explicit[tok] = ok
		}
	}
	for _, o := range offers {
		if ok, found := explicit[o]; found {
			if ok {
				return o
			}
			continue
		}
		if haveStar && star {
			return o
		}
	}
	return ""
}

// acceptable reports whether a parameter list leaves the coding with
// q > 0. No q parameter means q=1; a malformed q value means q=0.
func acceptable(params string) bool {
	for _, p := range strings.Split(params, ";") {
		k, v, found := strings.Cut(p, "=")
		if !found || strings.ToLower(strings.TrimSpace(k)) != "q" {
			continue
		}
		return qPositive(strings.TrimSpace(v))
	}
	return true
}

// qPositive applies the RFC 9110 qvalue grammar, "0" ["." up to 3 digits]
// or "1" ["." up to 3 zeros], and reports whether the weight is above 0.
// Anything outside the grammar is malformed and reports false.
func qPositive(v string) bool {
	whole, frac, _ := strings.Cut(v, ".")
	if (whole != "0" && whole != "1") || len(frac) > 3 {
		return false
	}
	positive := whole == "1"
	for _, c := range frac {
		if c < '0' || c > '9' || (whole == "1" && c != '0') {
			return false
		}
		if c != '0' {
			positive = true
		}
	}
	return positive
}
