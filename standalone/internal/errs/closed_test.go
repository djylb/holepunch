package errs

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/djylb/holepunch/standalone/internal/life"
)

func TestIsPeerClosed(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{syscall.EPIPE, true},
		{syscall.ECONNRESET, true},
		{syscall.Errno(10054), runtime.GOOS == "windows"}, // WSAECONNRESET
		{syscall.Errno(10053), runtime.GOOS == "windows"}, // WSAECONNABORTED
		{net.ErrClosed, true},
		{io.ErrClosedPipe, true},
		{nil, false},
		{io.EOF, false},
		{syscall.ECONNREFUSED, false},
		{os.ErrDeadlineExceeded, false},
		{errors.Join(syscall.EPIPE, io.ErrShortWrite), false},
		{life.Safe("write", func() { panic(syscall.EPIPE) }), false},
	} {
		if IsPeerClosed(tc.err) != tc.want {
			t.Errorf("IsPeerClosed(%v): want %v", tc.err, tc.want)
		}
		if tc.err != nil {
			wrapped := fmt.Errorf("close: %w", &net.OpError{Op: "write", Err: os.NewSyscallError("send", tc.err)})
			if IsPeerClosed(wrapped) != tc.want {
				t.Errorf("IsPeerClosed(%v): want %v", wrapped, tc.want)
			}
		}
	}
}
