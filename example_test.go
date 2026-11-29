package holepunch_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
)

// Example runs a whole deployment on a simulated Internet: a server with
// the NAT observer and the coordinator, and two clients behind NATs that
// punch a direct UDP path and send a datagram over it.
//
// Each side gets a dedicated signal. A deployment supplies its authenticated
// peer IDs and pairing policy when it hands both signals to the host.
func Example() {
	n := nattest.NewNetwork(nattest.WithSeed(1))
	defer func() { _ = n.Close() }()
	server := n.PublicHost(netip.IPv4Unspecified())
	hosts := [2]*nattest.Host{
		n.NAT(nattest.PortRestricted()).Host(),
		n.NAT(nattest.SymmetricSeq(1)).Host(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	host, err := coord.NewHost(ctx, coord.HostConfig{Env: holepunch.Env{Net: server}, Policy: holepunchtest.AllowAll()})
	if err != nil {
		log.Print(err)
		return
	}
	defer func() { _ = host.Close() }()

	var wg sync.WaitGroup
	var peers [2]coord.Peer
	var sessions [2]*holepunch.Session
	var errs [2]error
	for i, role := range []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder} {
		clientEnd, serverEnd := holepunchtest.SignalPair()
		peers[i] = coord.Peer{ID: holepunch.PeerID{byte(i + 1)}, Signal: serverEnd}
		wg.Go(func() {
			sessions[i], errs[i] = holepunch.Punch(ctx, clientEnd, holepunch.Options{
				Env: holepunch.Env{Net: hosts[i]}, ExpectRole: role,
			})
		})
	}
	_, pairErr := pairPeers(ctx, host, peers[0], peers[1], coord.PairOptions{})
	wg.Wait()
	defer func() {
		for _, s := range sessions {
			if s != nil {
				_ = s.Close()
			}
		}
	}()
	if err := errors.Join(pairErr, errs[0], errs[1]); err != nil {
		log.Print(err)
		return
	}
	initiator, responder := sessions[0], sessions[1]
	for _, s := range sessions {
		p := s.Result().Path
		fmt.Printf("%s: %s path over %s\n", s.Result().Role, p.Kind, p.Family)
	}

	// The sockets are the caller's now. An upper layer other than QUIC
	// filters the late handshake packets of the session out first.
	in := responder.FilterResidual(responder.PacketConn())
	to := net.UDPAddrFromAddrPort(initiator.Result().Path.RemoteAddr)
	if _, err := initiator.PacketConn().WriteTo([]byte("hello"), to); err != nil {
		log.Print(err)
		return
	}
	_ = in.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	nr, _, err := in.ReadFrom(buf)
	if err != nil {
		log.Print(err)
		return
	}
	fmt.Printf("responder read %q\n", buf[:nr])
	// Output:
	// initiator: public path over udp4
	// responder: public path over udp4
	// responder read "hello"
}

// ExamplePunch is the client side against a real server: the caller
// opens and authenticates the control connection, runs the session on it
// and, when no direct path is found, decides from the error whether and how
// to try again.
func ExamplePunch() {
	ctx := context.Background()
	var d tls.Dialer
	d.Config = &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "coordinator.example"}
	conn, err := d.DialContext(ctx, "tcp", "coordinator.example:4343")
	if err != nil {
		log.Fatal(err)
	}
	// Finish the application-specific authentication and pairing exchange
	// before handing the dedicated stream to Punch.
	sess, err := holepunch.Punch(ctx, holepunch.StreamSignal(conn), holepunch.Options{})
	if err != nil {
		var herr *holepunch.Error
		if !errors.As(err, &herr) {
			log.Print(err) // Punch only returns *holepunch.Error
			return
		}
		switch {
		case herr.Advice == protocol.AdviceRelayOnly:
			log.Printf("no direct path to this peer (%s): keep the relay", herr.Reason)
		case herr.Advice == protocol.AdviceBackgroundViable:
			log.Printf("%v: serve over the relay and punch again with Options.Mode = protocol.ModeBackground", herr)
		case herr.Reason.Class() == protocol.ClassTransient:
			log.Printf("%v: try again in %v", herr, max(herr.RetryAfter, 5*time.Second))
		default: // fatal, nat_hard or canceled: retrying now would end the same way
			log.Printf("hole punching failed: %v", herr)
		}
		return
	}
	defer func() { _ = sess.Close() }()

	res := sess.Result()
	pc := sess.PacketConn()
	_, err = pc.WriteTo([]byte("hello"), net.UDPAddrFromAddrPort(res.Path.RemoteAddr))
	fmt.Println(res.Path.Kind, res.Path.RemoteAddr, err)
}

func pairPeers(ctx context.Context, host *coord.Host, initiator, responder coord.Peer, opt coord.PairOptions) (coord.PairResult, error) {
	p, err := host.Open(ctx, initiator, responder.ID, opt)
	if err != nil {
		if responder.Signal != nil && responder.Signal != initiator.Signal {
			_ = responder.Signal.Close()
		}
		return coord.PairResult{}, err
	}
	return p.Join(responder.Signal, coord.JoinOptions{Addresses: responder.Addresses})
}
