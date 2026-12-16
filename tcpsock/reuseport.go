//go:build darwin || (linux && !386 && !amd64 && !arm)

package tcpsock

import "syscall"

const reusePort = syscall.SO_REUSEPORT
