package portmapper

import "syscall"

// shareMulticast lets other sockets have the same port.
func shareMulticast(fd int) error {
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
}
