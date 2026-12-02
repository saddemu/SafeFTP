package search

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseQuery(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		in     string
		tokens []string
		err    QueryError
	}{
		{"trim", "  ab ", []string{"ab"}, ""},
		{"too short", "a", nil, ErrTooShort},
		{"100 runes", strings.Repeat("é", 100), []string{strings.Repeat("e", 100)}, ""},
		{"101 runes", strings.Repeat("é", 101), nil, ErrTooLong},
		{"nul", "a\x00b", nil, ErrControl},
		{"newline", "a\nb", nil, ErrControl},
		{"invalid utf8", "\xff\xfe", nil, ErrInvalid},
		{"nine tokens capped", "a b c d e f g h i j", []string{"a", "b", "c", "d", "e", "f", "g", "h"}, ""},
		{"literal metachars", ".* [a-z] %_", []string{".*", "[a-z]", "%_"}, ""},
		{"fold and spaces", "ÀB  cd", []string{"ab", "cd"}, ""},
		{"empty", "", nil, ErrEmpty},
		{"blank", "   ", nil, ErrEmpty},
		{"only marks fold away", "́́", nil, ErrEmpty},
		{"mark token dropped", "ab ́́", []string{"ab"}, ""},
		{"unicode space trim", " ab ", []string{"ab"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			q, err := ParseQuery(c.in)
			if err != c.err {
				t.Fatalf("err = %q, want %q", err, c.err)
			}
			if c.err != "" {
				return
			}
			if !reflect.DeepEqual(q.Tokens, c.tokens) {
				t.Errorf("tokens = %q, want %q", q.Tokens, c.tokens)
			}
		})
	}
}

func TestParseQueryRaw(t *testing.T) {
	t.Parallel()
	q, err := ParseQuery("  Ab Cd ")
	if err != "" || q.Raw != "Ab Cd" {
		t.Fatalf("Raw = %q err = %q", q.Raw, err)
	}
}
