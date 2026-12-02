//go:build unix

package config

import "syscall"

const wOK = 0x2 // W_OK, avoids pulling in x/sys

// writableDir reports whether the process may write to p.
func writableDir(p string) bool { return syscall.Access(p, wOK) == nil }
