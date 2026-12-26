package tcpsock

import (
	"context"
	"net"
	"syscall"
)

func (b *binding) listenWildcard(ctx context.Context) (net.Listener, error) {
	ln, err := b.listenTCP(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := ln.(*net.TCPListener).SyscallConn()
	if err == nil {
		err = setOptions(raw, 1, reusePort)
	}
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// A plain Go listener enables SO_REUSEADDR. Only cooperate with sockets
// that also opt into SO_REUSEPORT.
func limitSharing(fd int) error {
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 0)
}
