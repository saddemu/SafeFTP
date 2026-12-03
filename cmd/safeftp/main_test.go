package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

const usageLine = "usage: safeftp <serve|verify|healthcheck|version>"

func TestRunVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if got := out.String(); !strings.HasPrefix(got, "safeftp dev\n") || got != versionText() {
		t.Fatalf("stdout = %q, want versionText() starting with %q", got, "safeftp dev\n")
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

func TestRunVerifyDispatch(t *testing.T) {
	var out, errb bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	if code := run([]string{"verify", "-config", missing}, &out, &errb); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.HasPrefix(errb.String(), "safeftp: ") || out.Len() != 0 {
		t.Fatalf("out=%q stderr=%q", out.String(), errb.String())
	}
}

func TestRunStreams(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 || errb.Len() != 0 || out.Len() == 0 {
		t.Fatalf("version: code=%d out=%q err=%q", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"version", "extra"}, &out, &errb); code != 2 {
		t.Fatalf("version extra: code = %d, want 2", code)
	}
	if out.Len() != 0 || !strings.Contains(errb.String(), usageLine) {
		t.Fatalf("version extra: out=%q err=%q", out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run(nil, &out, &errb); code != 2 || out.Len() != 0 {
		t.Fatalf("no args: code=%d out=%q", code, out.String())
	}
}
