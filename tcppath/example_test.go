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
		// Active needs a dedicated nonzero port to observe. Its Passive
		// peer may use port zero to let the listener choose one.
		return tcppath.Connect(ctx, tcppath.Options{
			Local: local, Mode: mode,
			Exchange: exchange, Authenticate: app.AuthenticatePeer,
		})
	}
	_ = connect
}
