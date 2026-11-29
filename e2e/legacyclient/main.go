// Command legacyclient exercises the original UDP and QUIC public APIs.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	hp "github.com/djylb/holepunch"
	fixture "github.com/djylb/holepunch/e2e/legacyclient/fixture"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/quicpath"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("expected signal address and role")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	role := protocol.Role(os.Args[2])
	id, err := quicpath.NewIdentity("interop")
	if err != nil {
		return err
	}
	var dialer net.Dialer
	carrier, err := dialer.DialContext(ctx, "tcp", os.Args[1])
	if err != nil {
		return err
	}
	defer carrier.Close()
	side := byte(1)
	if role == protocol.RoleResponder {
		side = 2
	}
	sess, err := hp.Punch(ctx, carrier, hp.Options{
		Network:         fixture.Network{IP: fixture.Addr(side)},
		ControlSecurity: protocol.ControlSecurityDeclared, TransportMode: "quic", TransportData: id.TransportData(),
	})
	if err != nil {
		return err
	}
	defer sess.Close()
	tls, err := id.TLSConfig(sess.Result())
	if err != nil {
		return err
	}
	if role == protocol.RoleInitiator {
		conn, err := quicpath.Dial(ctx, sess, tls, nil)
		if err != nil {
			return err
		}
		defer conn.Close()
		stream, err := conn.QUIC().OpenStreamSync(ctx)
		if err != nil {
			return err
		}
		deadline, _ := ctx.Deadline()
		if err := stream.SetDeadline(deadline); err != nil {
			return err
		}
		return fixture.Exchange(stream, true)
	}
	conn, err := quicpath.Accept(ctx, sess, tls, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	stream, err := conn.QUIC().AcceptStream(ctx)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}
	if err := fixture.Exchange(stream, false); err != nil {
		return err
	}
	select {
	case <-conn.Done():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
