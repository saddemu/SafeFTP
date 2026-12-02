// Package fsid is the one definition of "the same file state": device,
// inode, size and mtime. The ETag, the hash cache and Repr-Digest all
// compare files through it.
package fsid

import "io/fs"

// ID is a file's stat identity. Dev and Ino are 0 where the platform
// offers no such data (non-unix, or a synthetic FileInfo).
type ID struct {
	Dev, Ino      uint64
	Size, MtimeNS int64
}

// Of returns the identity of fi.
func Of(fi fs.FileInfo) ID {
	dev, ino := devIno(fi)
	return ID{Dev: dev, Ino: ino, Size: fi.Size(), MtimeNS: fi.ModTime().UnixNano()}
}

// Equal reports whether a and b describe the same file state.
func (a ID) Equal(b ID) bool { return a == b }

// CtimeNS returns the inode change time of fi in nanoseconds, or 0 where the
// platform offers none. Unlike mtime it moves on chmod and chown, which is
// what makes a hashed file that became unreadable detectable.
func CtimeNS(fi fs.FileInfo) int64 { return ctimeNS(fi) }
