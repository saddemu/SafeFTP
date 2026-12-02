//go:build unix

package fsid

import (
	"io/fs"
	"syscall"
)

// devIno returns the device and inode from *syscall.Stat_t. A FileInfo
// without it (e.g. a synthetic one) yields zeros.
func devIno(fi fs.FileInfo) (dev, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return statField(st.Dev), statField(st.Ino)
	}
	return 0, 0
}

// statField widens a Stat_t field to uint64. Dev/Ino types differ per
// platform (int32 on darwin, uint64 on linux); the bits are only compared
// and hashed, so a sign-extended value is still a stable identifier.
func statField[T ~int32 | ~int64 | ~uint32 | ~uint64](v T) uint64 {
	return uint64(v)
}
