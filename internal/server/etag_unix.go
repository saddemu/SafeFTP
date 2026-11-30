//go:build unix

package server

import (
	"io/fs"
	"syscall"
)

// devIno returns the device and inode from *syscall.Stat_t. A FileInfo
// without it (e.g. a synthetic one) yields zeros, i.e. size+mtime only.
func devIno(fi fs.FileInfo) (dev, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Dev), uint64(st.Ino) //nolint:unconvert,gosec // field types differ per platform
	}
	return 0, 0
}
