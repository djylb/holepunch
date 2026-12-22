package tcpsock

import "syscall"

// A plain Go listener enables SO_REUSEADDR. Only cooperate with sockets
// that also opt into SO_REUSEPORT.
func limitSharing(fd int) error {
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 0)
}
