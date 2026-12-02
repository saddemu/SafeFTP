//go:build !unix

package scanner

import "testing"

// mkfifo skips: named pipes are not available here, so the tests that
// build a FIFO fixture cannot run. It exists so the package compiles.
func mkfifo(t *testing.T, _ string) {
	t.Helper()
	t.Skip("named pipes are not supported on this platform")
}
