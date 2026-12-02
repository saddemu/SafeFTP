//go:build !(linux || openbsd || dragonfly || solaris || aix || darwin || freebsd || netbsd)

package fsid

import "io/fs"

// ctimeNS has no source on this platform (windows, plan9, js, wasip1 and
// the like have none): it is 0 and the ctime recheck of
// the scanner (R13) and the racy-clean ctime check are disabled there, which
// leaves the mtime checks.
func ctimeNS(fs.FileInfo) int64 { return 0 }
