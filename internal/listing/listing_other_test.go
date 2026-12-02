//go:build !unix

package listing

import "testing"

// mkfifo: no FIFOs here; the fixture simply has none.
func mkfifo(*testing.T, string) {}
