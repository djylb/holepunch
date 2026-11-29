// Package interopfixture gives separate test processes a common UDP network.
package interopfixture

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// Addr assigns each participant an address from a documentation prefix.
func Addr(side byte) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, side}) }

// Loopback is the carrier for the simulated network.
func Loopback() netip.Addr { return netip.AddrFrom4([4]byte{127, 0, 0, 1}) }

// Network maps each pretend host to real loopback sockets with unique ports.
// A test-only header carries the virtual source and destination addresses.
type Network struct {
	IP   netip.Addr
	IPv6 netip.Addr
	// Gate6 withholds IPv6 packets until it closes. A nil channel leaves IPv6 open.
	Gate6 <-chan struct{}
}

// Addr6 assigns a virtual IPv6 address to a participant.
func Addr6(side byte) netip.Addr { return netip.AddrFrom16([16]byte{0x20, 1, 0xdb, 8, 15: side}) }

// ListenPacket binds a virtual socket.
func (n Network) ListenPacket(ctx context.Context, network string, addr netip.AddrPort, _ string) (net.PacketConn, error) {
	ip, err := n.OutboundAddr(ctx, network)
	if err != nil || addr.Addr().IsValid() && !addr.Addr().IsUnspecified() && addr.Addr() != ip {
		return nil, errors.New("fixture address unavailable")
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(Loopback(), addr.Port()).String())
	if err != nil {
		return nil, err
	}
	local := netip.AddrPortFrom(ip, pc.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	return &packetConn{PacketConn: pc, local: local, gate6: n.Gate6}, nil
}

// InterfaceAddrs returns the virtual interface.
func (n Network) InterfaceAddrs() ([]net.Interface, [][]netip.Prefix, error) {
	addrs := []netip.Prefix{netip.PrefixFrom(n.IP, 24)}
	if n.IPv6.IsValid() {
		addrs = append(addrs, netip.PrefixFrom(n.IPv6, 64))
	}
	return []net.Interface{{Name: "test", Flags: net.FlagUp}}, [][]netip.Prefix{addrs}, nil
}

// OutboundAddr returns the virtual IPv4 source address.
func (n Network) OutboundAddr(_ context.Context, network string) (netip.Addr, error) {
	switch {
	case network == "udp4":
		return n.IP, nil
	case network == "udp6" && n.IPv6.IsValid():
		return n.IPv6, nil
	default:
		return netip.Addr{}, errors.New("fixture address unavailable")
	}
}

// LookupNetIP rejects DNS requests.
func (n Network) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("fixture has no DNS")
}

type packetConn struct {
	net.PacketConn
	local netip.AddrPort
	gate6 <-chan struct{}
}

func (c *packetConn) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(c.local) }

const headerSize = 32

func (c *packetConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	wire := make([]byte, headerSize+len(buf))
	for {
		n, from, err := c.PacketConn.ReadFrom(wire)
		if err != nil {
			return 0, nil, err
		}
		if n < headerSize || netip.AddrFrom16([16]byte(wire[16:32])).Unmap() != c.local.Addr() {
			continue
		}
		udp := from.(*net.UDPAddr).AddrPort()
		source := netip.AddrPortFrom(netip.AddrFrom16([16]byte(wire[:16])).Unmap(), udp.Port())
		return copy(buf, wire[headerSize:n]), net.UDPAddrFromAddrPort(source), nil
	}
}

func (c *packetConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || udp.AddrPort().Addr().Unmap().Is4() != c.local.Addr().Is4() {
		return 0, errors.New("invalid fixture destination")
	}
	ap := udp.AddrPort()
	if c.local.Addr().Is6() && c.gate6 != nil {
		select {
		case <-c.gate6:
		default:
			return len(buf), nil
		}
	}
	source, destination := c.local.Addr().As16(), ap.Addr().As16()
	wire := make([]byte, headerSize+len(buf))
	copy(wire[:16], source[:])
	copy(wire[16:32], destination[:])
	copy(wire[headerSize:], buf)
	n, err := c.PacketConn.WriteTo(wire, net.UDPAddrFromAddrPort(netip.AddrPortFrom(Loopback(), ap.Port())))
	return max(n-headerSize, 0), err
}
