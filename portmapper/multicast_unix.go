//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package portmapper

import (
	"net"
	"net/netip"
	"os"
	"syscall"
)

// listenMulticast hears what is sent to group on the network of local, an
// address of this host. The socket is bound to the group and not to the
// wildcard address, as package net would do it: programs that share the port
// go on getting what is sent to them alone.
//
//holepunch:netimpl
func listenMulticast(local netip.Addr, group netip.AddrPort) (net.PacketConn, error) {
	family := syscall.AF_INET
	var addr syscall.Sockaddr
	var join func(fd int) error
	if group.Addr().Is4() {
		addr = &syscall.SockaddrInet4{Port: int(group.Port()), Addr: group.Addr().As4()}
		join = func(fd int) error {
			return syscall.SetsockoptIPMreq(fd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, &syscall.IPMreq{Multiaddr: group.Addr().As4(), Interface: local.As4()})
		}
	} else {
		index, err := interfaceOf(local)
		if err != nil {
			return nil, err
		}
		family = syscall.AF_INET6
		addr = &syscall.SockaddrInet6{Port: int(group.Port()), Addr: group.Addr().As16(), ZoneId: uint32(index)}
		join = func(fd int) error {
			return syscall.SetsockoptIPv6Mreq(fd, syscall.IPPROTO_IPV6, syscall.IPV6_JOIN_GROUP, &syscall.IPv6Mreq{Multiaddr: group.Addr().As16(), Interface: uint32(index)})
		}
	}
	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(family, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	f := os.NewFile(uintptr(fd), "portmap announcements")
	defer func() { _ = f.Close() }() // FilePacketConn has its own copy
	if err := shareMulticast(fd); err != nil {
		return nil, os.NewSyscallError("setsockopt", err)
	}
	if err := syscall.Bind(fd, addr); err != nil {
		return nil, os.NewSyscallError("bind", err)
	}
	if err := join(fd); err != nil {
		return nil, os.NewSyscallError("setsockopt", err)
	}
	return net.FilePacketConn(f)
}
