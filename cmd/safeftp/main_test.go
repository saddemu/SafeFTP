package main

import (
	"bytes"
	"strings"
	"testing"
)

const usageLine = "usage: safeftp <serve|verify|healthcheck|version>"

func TestRunVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if got, want := out.String(), "safeftp dev\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestRunUnknown(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"nope"}, &out, &errb); code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), usageLine) {
		t.Fatalf("stderr = %q, want usage line", errb.String())
	}
}

func TestRunNoArgs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), usageLine) {
		t.Fatalf("stderr = %q, want usage line", errb.String())
	}
}

func TestRunNotImplemented(t *testing.T) {
	for _, c := range []string{"serve", "verify", "healthcheck"} {
		var out, errb bytes.Buffer
		if code := run([]string{c}, &out, &errb); code != 1 {
			t.Fatalf("%s: code = %d, want 1", c, code)
		}
		if !strings.Contains(errb.String(), "not implemented") {
			t.Fatalf("%s: stderr = %q", c, errb.String())
		}
	}
}
