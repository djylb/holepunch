//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package portmapper

import (
	"errors"
	"net"
	"net/netip"
)

// listenMulticast hears what is sent to group on the network of local, an
// address of this host. Here a socket cannot be bound to the group, and one on
// all addresses could take datagrams from the system's own SSDP service.
//
//holepunch:netimpl
func listenMulticast(local netip.Addr, group netip.AddrPort) (net.PacketConn, error) {
	if group.Port() == ssdpPort {
		return nil, errors.ErrUnsupported
	}
	index, err := interfaceOf(local)
	if err != nil {
		return nil, err
	}
	ifi, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, err
	}
	return net.ListenMulticastUDP(udpNetwork(group.Addr().Is6()), ifi, net.UDPAddrFromAddrPort(group))
}
