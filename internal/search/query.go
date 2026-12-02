package search

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Query limits.
const (
	minQueryRunes = 2
	maxQueryRunes = 100
	maxTokens     = 8
)

// QueryError classifies a rejected query. It is never sent to clients as an
// error; the HTTP layer maps it to an i18n message key.
type QueryError string

// Query rejection reasons. The zero value "" means success.
const (
	ErrEmpty    QueryError = "empty"
	ErrTooShort QueryError = "too_short"
	ErrTooLong  QueryError = "too_long"
	ErrControl  QueryError = "control"
	ErrInvalid  QueryError = "invalid"
)

// Query is a parsed search query. Tokens are already folded; every character
// is literal (no regex or glob).
type Query struct {
	Raw    string
	Tokens []string
}

// ParseQuery validates raw and splits it into at most eight folded tokens.
func ParseQuery(raw string) (Query, QueryError) {
	if !utf8.ValidString(raw) {
		return Query{}, ErrInvalid
	}
	raw = strings.TrimFunc(raw, unicode.IsSpace)
	if raw == "" {
		return Query{}, ErrEmpty
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return Query{}, ErrControl
		}
	}
	switch n := utf8.RuneCountInString(raw); {
	case n < minQueryRunes:
		return Query{}, ErrTooShort
	case n > maxQueryRunes:
		return Query{}, ErrTooLong
	}
	fields := strings.FieldsFunc(raw, unicode.IsSpace)
	if len(fields) > maxTokens {
		fields = fields[:maxTokens]
	}
	tokens := make([]string, 0, len(fields))
	for _, f := range fields {
		if folded, _ := Fold(f); folded != "" {
			tokens = append(tokens, folded)
		}
	}
	if len(tokens) == 0 {
		return Query{}, ErrEmpty
	}
	return Query{Raw: raw, Tokens: tokens}, ""
}
