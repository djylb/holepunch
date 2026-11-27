//go:build !windows

package udpsock

import (
	"errors"
	"syscall"
)

func portUnavailableErrno(e syscall.Errno) bool {
	return portInUseErrno(e) || errors.Is(e, syscall.EACCES)
}

func portInUseErrno(e syscall.Errno) bool { return errors.Is(e, syscall.EADDRINUSE) }
