package tcpsock

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/djylb/netmon"
)

func (b *binding) listenWildcard(ctx context.Context) (net.Listener, error) {
	at := b.local
	ln, err := b.listenOnly(ctx, exclusive)
	if at.Port() == 0 || !errors.Is(err, syscall.EADDRINUSE) {
		return ln, err
	}
	// Connections of a closed listener in TIME_WAIT also refuse the
	// exclusive bind. They give way to SO_REUSEADDR at each address in
	// turn, while a listener there does not.
	if held := holdEach(at); held != nil {
		return nil, held
	}
	b.local = at
	return b.listenOnly(ctx, readdress)
}

func (b *binding) listenOnly(ctx context.Context, share netmon.Control) (net.Listener, error) {
	// Darwin allows IPv4 and dual-stack wildcards to coexist. Hold the
	// IPv4 port through the dual-stack bind, then let the listener take
	// IPv4 traffic. Concrete dials can reuse the port on their own.
	if b.local.Addr().Is6() {
		v4 := binding{local: netip.AddrPortFrom(netip.IPv4Unspecified(), b.local.Port()), control: share}
		err := v4.hold()
		if v4.release != nil {
			defer func() { _ = v4.release() }()
		}
		if err != nil {
			return nil, err
		}
		b.local = netip.AddrPortFrom(b.local.Addr(), v4.local.Port())
	}
	l := *b
	l.control = netmon.JoinControls(share, b.control)
	return l.listenTCP(ctx)
}

// holdEach briefly binds the port at every local address a wildcard covers.
//
//holepunch:netimpl
func holdEach(at netip.AddrPort) error {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		// The system refuses a link-local address without its zone.
		if ip = ip.Unmap(); !ok || ip.IsLinkLocalUnicast() && ip.Is6() || at.Addr().Is4() && ip.Is6() {
			continue
		}
		one := binding{local: netip.AddrPortFrom(ip, at.Port()), control: readdress}
		err = one.hold()
		if one.release != nil {
			_ = one.release()
		}
		if errors.Is(err, syscall.EADDRINUSE) {
			return err
		}
	}
	return nil
}

// Clear net.ListenConfig's default so bind checks concrete listeners too.
func exclusive(_, _ string, c syscall.RawConn) error {
	return setOptions(c, 0, syscall.SO_REUSEADDR)
}

func readdress(_, _ string, c syscall.RawConn) error {
	return setOptions(c, 1, syscall.SO_REUSEADDR)
}

func limitSharing(_ int) error { return nil }
