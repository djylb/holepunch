//go:build linux || darwin

package tcpsock

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"

	"github.com/djylb/netmon"
)

func prepare(local netip.AddrPort, _ bool) (binding, error) {
	b := binding{local: local, release: func() error { return nil }}
	if !local.Addr().IsUnspecified() {
		b.control = reuse
	}
	return b, nil
}

func (b *binding) listen(ctx context.Context) (net.Listener, error) {
	if !b.local.Addr().IsUnspecified() {
		return b.listenTCP(ctx)
	}
	// Bind before opting into port reuse so we cannot join another
	// listener's reuse group. Outgoing sockets still need both options.
	listener := *b
	b.control = netmon.JoinControls(reuse, b.control)
	return listener.listenWildcard(ctx)
}

func reuse(_, _ string, c syscall.RawConn) error {
	return setOptions(c, 1, syscall.SO_REUSEADDR, reusePort)
}

func setOptions(c syscall.RawConn, value int, options ...int) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		for _, opt := range options {
			if sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, opt, value); sockErr != nil {
				return
			}
		}
	})
	if err != nil {
		return err
	}
	return os.NewSyscallError("setsockopt", sockErr)
}

// Keep a bound, non-listening TCP socket for the entire dialer's lifetime.
// No close-and-rebind window between port selection and observation.
func (b *binding) hold() error {
	ip := b.local.Addr()
	family := syscall.AF_INET
	var addr syscall.Sockaddr
	if ip.Is4() {
		addr = &syscall.SockaddrInet4{Port: int(b.local.Port()), Addr: ip.As4()}
	} else {
		family = syscall.AF_INET6
		v6 := &syscall.SockaddrInet6{Port: int(b.local.Port()), Addr: ip.As16()}
		if ip.Zone() != "" {
			iface, err := netmonZone(ip.Zone())
			if err != nil {
				return err
			}
			v6.ZoneId = uint32(iface)
		}
		addr = v6
	}
	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	f := os.NewFile(uintptr(fd), "tcp port")
	b.release = f.Close
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	if err := b.control(networkFor(b.local), b.local.String(), raw); err != nil {
		return err
	}
	if err := limitSharing(fd); err != nil {
		return err
	}
	if err = syscall.Bind(fd, addr); err != nil {
		return os.NewSyscallError("bind", err)
	}
	actual, err := syscall.Getsockname(fd)
	if err != nil {
		return os.NewSyscallError("getsockname", err)
	}
	var port int
	switch a := actual.(type) {
	case *syscall.SockaddrInet4:
		port = a.Port
	case *syscall.SockaddrInet6:
		port = a.Port
	}
	if port <= 0 || port > 65535 || b.local.Port() != 0 && uint16(port) != b.local.Port() {
		return syscall.EADDRNOTAVAIL
	}
	b.local = netip.AddrPortFrom(ip, uint16(port))
	return nil
}

func netmonZone(zone string) (int, error) {
	if index, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return int(index), nil
	}
	interfaces, err := netmon.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, i := range interfaces {
		if i.Name == zone {
			return i.Index, nil
		}
	}
	return 0, syscall.ENODEV
}
