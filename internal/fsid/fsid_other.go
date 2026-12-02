//go:build !unix

package fsid

import "io/fs"

// devIno has no portable device/inode source here: identity is size and
// mtime only.
func devIno(fs.FileInfo) (dev, ino uint64) { return 0, 0 }
