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
type Network struct{ IP netip.Addr }

// ListenPacket binds a virtual IPv4 socket.
func (n Network) ListenPacket(ctx context.Context, network string, addr netip.AddrPort, _ string) (net.PacketConn, error) {
	if network != "udp4" || addr.Addr().IsValid() && !addr.Addr().IsUnspecified() && addr.Addr() != n.IP {
		return nil, errors.New("fixture address unavailable")
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, network, netip.AddrPortFrom(Loopback(), addr.Port()).String())
	if err != nil {
		return nil, err
	}
	local := netip.AddrPortFrom(n.IP, pc.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	return &packetConn{PacketConn: pc, local: local}, nil
}

// InterfaceAddrs returns the virtual interface.
func (n Network) InterfaceAddrs() ([]net.Interface, [][]netip.Prefix, error) {
	return []net.Interface{{Name: "test", Flags: net.FlagUp}}, [][]netip.Prefix{{netip.PrefixFrom(n.IP, 24)}}, nil
}

// OutboundAddr returns the virtual IPv4 source address.
func (n Network) OutboundAddr(_ context.Context, network string) (netip.Addr, error) {
	if network != "udp4" {
		return netip.Addr{}, errors.New("fixture address unavailable")
	}
	return n.IP, nil
}

// LookupNetIP rejects DNS requests.
func (n Network) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("fixture has no DNS")
}

type packetConn struct {
	net.PacketConn
	local netip.AddrPort
}

func (c *packetConn) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(c.local) }

const headerSize = 8

func (c *packetConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	wire := make([]byte, headerSize+len(buf))
	for {
		n, from, err := c.PacketConn.ReadFrom(wire)
		if err != nil {
			return 0, nil, err
		}
		if n < headerSize || netip.AddrFrom4([4]byte(wire[4:8])) != c.local.Addr() {
			continue
		}
		udp := from.(*net.UDPAddr).AddrPort()
		source := netip.AddrPortFrom(netip.AddrFrom4([4]byte(wire[:4])), udp.Port())
		return copy(buf, wire[headerSize:n]), net.UDPAddrFromAddrPort(source), nil
	}
}

func (c *packetConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || !udp.AddrPort().Addr().Unmap().Is4() {
		return 0, errors.New("invalid fixture destination")
	}
	ap := udp.AddrPort()
	source, destination := c.local.Addr().As4(), ap.Addr().Unmap().As4()
	wire := make([]byte, headerSize+len(buf))
	copy(wire[:4], source[:])
	copy(wire[4:8], destination[:])
	copy(wire[headerSize:], buf)
	n, err := c.PacketConn.WriteTo(wire, net.UDPAddrFromAddrPort(netip.AddrPortFrom(Loopback(), ap.Port())))
	return max(n-headerSize, 0), err
}
