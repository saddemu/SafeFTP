//go:build linux || openbsd || dragonfly || solaris || aix

package fsid

import (
	"io/fs"
	"syscall"
)

// ctimeNS returns the inode change time from *syscall.Stat_t, or 0.
func ctimeNS(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return int64(st.Ctim.Sec)*1e9 + int64(st.Ctim.Nsec)
	}
	return 0
}
