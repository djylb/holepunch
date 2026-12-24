//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package portmapper

import "syscall"

// shareMulticast lets other sockets have the same port.
func shareMulticast(fd int) error {
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
}
