package errs

import (
	"errors"
	"io"
	"net"
	"runtime"
	"syscall"

	"github.com/djylb/holepunch/standalone/internal/life"
)

// IsPeerClosed reports whether err indicates a closed or reset connection.
// The caller decides which operations can tolerate a closed peer.
func IsPeerClosed(err error) bool {
	// Do not lose a panic or a separate failure joined to the close error.
	var joined interface{ Unwrap() []error }
	if life.IsPanic(err) || errors.As(err, &joined) {
		return false
	}
	const (
		wsaECONNRESET   syscall.Errno = 10054
		wsaECONNABORTED syscall.Errno = 10053
	)
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) ||
		runtime.GOOS == "windows" && (errors.Is(err, wsaECONNRESET) || errors.Is(err, wsaECONNABORTED))
}
