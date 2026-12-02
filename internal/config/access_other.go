//go:build !unix

package config

// writableDir has no portable access(2) here; the read-only-mount warning
// is a unix deployment check, so it never fires.
func writableDir(string) bool { return false }
