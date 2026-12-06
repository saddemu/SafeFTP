package config

import (
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Key format shared by the README reference table and this test: the dotted
// yaml path of a leaf field (limits.downloads_total). A slice of structs adds
// "[]" after its key (sections[].name, sections[].sources[].path); a slice of
// scalars is a leaf (hidden_patterns). Container structs and slices of structs
// (limits, sections[], sections[].sources[]) get no row of their own, and
// fields tagged yaml:"-" are skipped. Each table row's first cell is the key
// in backticks. Not supported (they would need handling here): ",inline"
// fields, pointer-to-struct fields and maps.

func collectKeys(tb testing.TB, t reflect.Type, prefix string, out *[]string) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if tag == "-" {
			continue
		}
		if tag == "" {
			// yaml.v3 would accept the field under its lower-cased name.
			tb.Errorf("field %s.%s has no yaml tag", t.Name(), f.Name)
			continue
		}
		key := prefix + tag
		ft := f.Type
		suffix := ""
		if ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct {
			ft, suffix = ft.Elem(), "[]"
		}
		if ft.Kind() == reflect.Struct {
			collectKeys(tb, ft, key+suffix+".", out)
			continue
		}
		*out = append(*out, key)
	}
}

var rowKeyRE = regexp.MustCompile("^\\|\\s*`([^`]+)`\\s*\\|")

func TestReadmeConfigReferenceComplete(t *testing.T) {
	var want []string
	collectKeys(t, reflect.TypeOf(Config{}), "", &want)

	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	const startMark, endMark = "<!-- config-reference:start -->", "<!-- config-reference:end -->"
	a, b := strings.Index(s, startMark), strings.Index(s, endMark)
	if a < 0 || b < a {
		t.Fatalf("README.md lacks the %s ... %s markers", startMark, endMark)
	}
	got := map[string]int{}
	for _, line := range strings.Split(s[a+len(startMark):b], "\n") {
		if m := rowKeyRE.FindStringSubmatch(line); m != nil {
			got[m[1]]++
		}
	}

	wantSet := map[string]bool{}
	var missing, dup, extra []string
	for _, k := range want {
		wantSet[k] = true
		if got[k] == 0 {
			missing = append(missing, k)
		}
	}
	for k, n := range got {
		if !wantSet[k] {
			extra = append(extra, k)
		}
		if n > 1 {
			dup = append(dup, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	sort.Strings(dup)
	if len(missing)+len(extra)+len(dup) > 0 {
		t.Errorf("README config reference out of sync with Config:\n missing: %v\n unknown: %v\n duplicated: %v",
			missing, extra, dup)
	}
}
