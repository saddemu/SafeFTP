//go:build unix

package server

import (
	"reflect"
	"syscall"
)

// statWith builds a Stat_t whose Dev/Ino field types differ per platform.
func statWith(dev, ino uint64) any {
	st := &syscall.Stat_t{}
	v := reflect.ValueOf(st).Elem()
	for name, val := range map[string]uint64{"Dev": dev, "Ino": ino} {
		f := v.FieldByName(name)
		if f.CanUint() {
			f.SetUint(val)
		} else {
			f.SetInt(int64(val)) //nolint:gosec // small test values
		}
	}
	return st
}
