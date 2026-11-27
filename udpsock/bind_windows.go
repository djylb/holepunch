package udpsock

import (
	"errors"
	"syscall"
)

// Winsock bind errors (winerror.h).
const (
	errWSAEACCES     syscall.Errno = 10013
	errWSAEADDRINUSE syscall.Errno = 10048
)

func portUnavailableErrno(e syscall.Errno) bool {
	return portInUseErrno(e) || e == errWSAEACCES || errors.Is(e, syscall.EACCES)
}

func portInUseErrno(e syscall.Errno) bool {
	return e == errWSAEADDRINUSE || errors.Is(e, syscall.EADDRINUSE)
}
