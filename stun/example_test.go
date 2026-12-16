package stun_test

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/djylb/holepunch/stun"
)

// Query asks a public STUN server for this socket's public address.
func ExampleQuery() {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, s := range stun.DefaultServers() {
		ua, err := net.ResolveUDPAddr("udp4", s)
		if err != nil {
			continue
		}
		if mapped, err := stun.Query(ctx, conn, ua.AddrPort()); err == nil {
			fmt.Println("public address:", mapped)
			return
		}
	}
}

// Repeat QueryTCP on the same connection to refresh its mapping.
func ExampleQueryTCP() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer func() { _ = listener.Close() }()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return
	}
	var dialer net.Dialer
	client, err := dialer.DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return
	}
	server, err := listener.AcceptTCP()
	if err != nil {
		_ = client.Close()
		return
	}
	done := make(chan error, 1)
	go func() {
		err := stun.ServeTCPConn(ctx, server)
		_ = server.Close()
		done <- err
	}()
	for range 2 {
		mapped, err := stun.QueryTCP(ctx, client)
		if err != nil {
			break
		}
		fmt.Println(mapped == client.LocalAddr().(*net.TCPAddr).AddrPort())
	}
	_ = client.Close()
	fmt.Println(<-done)
	// Output:
	// true
	// true
	// <nil>
}
