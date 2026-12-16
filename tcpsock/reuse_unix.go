//go:build linux || darwin

package tcpsock

import (
	"net/netip"
	"os"
	"syscall"
)

func prepare(local netip.AddrPort, _ bool) (binding, error) {
	return binding{local: local, control: reuse, release: func() error { return nil }}, nil
}

func reuse(_, _ string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		for _, opt := range [...]int{syscall.SO_REUSEADDR, reusePort} {
			if sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, opt, 1); sockErr != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	return os.NewSyscallError("setsockopt", sockErr)
}
