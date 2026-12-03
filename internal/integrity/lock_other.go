//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package integrity

// LockCacheDir is a no-op where flock is unavailable: there the cache is
// not protected against a concurrent `verify -update`.
func LockCacheDir(string) (release func(), err error) { return func() {}, nil }
