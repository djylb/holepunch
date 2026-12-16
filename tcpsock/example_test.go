package tcpsock_test

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/tcpsock"
)

func ExampleListen() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	local := netip.AddrPortFrom(netip.IPv6Loopback(), 0)
	peer, err := tcpsock.Listen(ctx, local)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = peer.Close() }()

	ep, err := tcpsock.Listen(ctx, local)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = ep.Close() }()

	// ep can also accept connections on ep.LocalAddr() while dialing.
	out, err := ep.DialContext(ctx, peer.LocalAddr())
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = out.Close() }()
	in, err := peer.Accept()
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = in.Close() }()
	fmt.Println(in.RemoteAddr().String() == ep.LocalAddr().String())
}

func ExampleDialContext() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	local := netip.AddrPortFrom(netip.IPv6Loopback(), 0)
	peer, err := tcpsock.Listen(ctx, local)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = peer.Close() }()

	// For simultaneous open, agree on both ports in advance and have
	// the peer also call DialContext with local and remote reversed.
	c, err := tcpsock.DialContext(ctx, local, peer.LocalAddr())
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = c.Close() }()
	fmt.Println(c.LocalAddr())
}
