package errkind

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

// leaky is an error type whose message carries a host path.
type leaky struct{ path string }

func (e *leaky) Error() string { return "failed on " + e.path }

func TestKind(t *testing.T) {
	hostPath := "/srv/private-host-dir/file"
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{&fs.PathError{Op: "open", Path: hostPath, Err: syscall.EACCES}, "permission denied"},
		{&fs.PathError{Op: "open", Path: hostPath, Err: syscall.ENOENT}, "no such file or directory"},
		{&fs.PathError{Op: "read", Path: hostPath, Err: syscall.EIO}, "input/output error"},
		{&fs.PathError{Op: "open", Path: hostPath, Err: fs.ErrNotExist}, "file does not exist"},
		{fs.ErrPermission, "permission denied"},
		{context.DeadlineExceeded, "context deadline exceeded"},
		{context.Canceled, "context canceled"},
		{io.ErrUnexpectedEOF, "unexpected EOF"},
		{errors.New("boom " + hostPath), "other error (*errors.errorString)"},
		{&leaky{hostPath}, "other error (*errkind.leaky)"},
	} {
		got := Kind(tc.err)
		if got != tc.want || strings.Contains(got, hostPath) {
			t.Errorf("Kind(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}
