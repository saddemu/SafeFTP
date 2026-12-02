//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestVerifyFIFOSkipped(t *testing.T) {
	cfg, data, _ := verifyEnv(t)
	if err := syscall.Mkfifo(filepath.Join(data, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := verify(t, "-config", cfg)
	if code != 0 || out != "verified 0 files: 0 mismatches, 0 changed, 0 missing, 0 gone, 0 unreadable\n" {
		t.Fatalf("code=%d out=%q", code, out)
	}
}
