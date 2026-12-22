package tcppath_test

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/tcppath"
)

// The application binds both connections to the current attempt. Its host
// calls IntroduceTCP on the two authenticated observation sockets and sends
// each result back over private signaling once both peers are ready.
func ExampleConnect() {
	type signaling interface {
		Observe(context.Context, net.Conn) (coord.TCPIntroduction, error)
		AuthenticatePeer(context.Context, net.Conn) (net.Conn, error)
	}

	connect := func(ctx context.Context, app signaling, local, observer netip.AddrPort, mode tcppath.Mode) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		exchange := func(ctx context.Context, _ netip.AddrPort, dial tcppath.DialFunc) (netip.AddrPort, func() error, error) {
			c, err := dial(ctx, observer)
			if err != nil {
				return netip.AddrPort{}, nil, err
			}
			intro, err := app.Observe(ctx, c)
			return intro.Remote, nil, err
		}
		// Port zero reserves a port before Exchange in all modes.
		return tcppath.Connect(ctx, tcppath.Options{
			Local: local, Mode: mode,
			Exchange: exchange, Authenticate: app.AuthenticatePeer,
		})
	}
	_ = connect
}

// The application authenticates both kinds of connection and supplies
// a private signal dedicated to this pairing.
func ExampleAttempt() {
	type application interface {
		Register(context.Context, uint16, net.Conn) error
		Verify(context.Context, uint16, net.Conn) (net.Conn, [32]byte, error)
	}
	open := func(ctx context.Context, app application, signal tcppath.Signal, local netip.Addr, observer netip.AddrPort, inbound bool) (net.Conn, []tcppath.Round, error) {
		return tcppath.Attempt(ctx, tcppath.AttemptOptions{
			Signal: signal, Reachable: inbound,
			Local: func(uint16) netip.AddrPort { return netip.AddrPortFrom(local, 0) },
			Observe: func(ctx context.Context, n uint16, _ netip.AddrPort, dial tcppath.DialFunc) (func() error, error) {
				c, err := dial(ctx, observer)
				if err != nil {
					return nil, err
				}
				return nil, app.Register(ctx, n, c)
			},
			Authenticate: app.Verify,
		})
	}
	_ = open
}
