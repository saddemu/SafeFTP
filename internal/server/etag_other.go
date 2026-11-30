//go:build !unix

package server

import "io/fs"

// devIno has no portable device/inode source here, so the ETag is derived
// from size and mtime only.
func devIno(fs.FileInfo) (dev, ino uint64) { return 0, 0 }
