//go:build !unix

package server

// statWith has no platform stat data to build here; the ETag then uses
// size+mtime only, so the dev/ino tests are not meaningful.
func statWith(dev, ino uint64) any { return nil }
