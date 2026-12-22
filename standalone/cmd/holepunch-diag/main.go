package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/client"
	"github.com/djylb/holepunch/standalone/cmd/internal/cli"
	"github.com/djylb/holepunch/standalone/cmd/internal/clientcfg"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
)

// mode is the transport both sides offer, so that the server pairs them.
const mode = "udp_echo"

// idleLimit ends an echo session whose path stayed silent this long.
const idleLimit = 30 * time.Second

// pingMagic starts every diagnostic datagram.
const pingMagic = "hpdiag1"

const usage = `usage:
  holepunch-diag echo  -server ADDR -pin PIN -id ID
  holepunch-diag probe -server ADDR -pin PIN -id ID [-count 5] [-interval 500ms]
  holepunch-diag keep  [-network tcp|udp] [-local ADDR:PORT] [-observer HOST:PORT]... [-checker HOST:PORT]... [-router]
  holepunch-diag checker [-listen ADDR:PORT] [-public IP]`

func main() {
	cli.Dispatch("holepunch-diag", usage, os.Args[1:], map[string]func([]string) error{
		"echo":    runEcho,
		"probe":   runProbe,
		"keep":    runKeep,
		"checker": runChecker,
	})
}

// newClient parses args and returns the Client they configure
// (clientcfg.Flags.NewClient) and the func that closes it.
func newClient(fs *flag.FlagSet, cf *clientcfg.Flags, args []string) (*clientcfg.Client, error) {
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return cf.NewClient(cli.Logger(cf.Debug))
}

func runEcho(args []string) error {
	var (
		cf clientcfg.Flags
		id string
	)
	fs := flag.NewFlagSet("holepunch-diag echo", flag.ContinueOnError)
	cf.Register(fs)
	fs.StringVar(&id, "id", "", "host ID to register (required)")
	c, err := newClient(fs, &cf, args)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if id == "" {
		return errors.New("-id is required")
	}
	ctx, stop := cli.SignalContext()
	defer stop()
	fmt.Printf("echo host %s registered; waiting for sessions\n", id)
	opts := udpOptions(c, protocol.RoleResponder)
	return c.Serve(ctx, client.Registration{HostID: id}, func(ctx context.Context, ch *client.Channel) {
		s, err := holepunch.Punch(ctx, ch.Signal, opts)
		if err != nil {
			_ = ch.ReportTransport(proto.TransportFailed, "UDP punch failed")
			return
		}
		defer func() { _ = s.Close() }()
		report(os.Stdout, ch.Info(), s)
		n := echo(ctx, s)
		_ = ch.ReportTransport(proto.TransportDiagnostic, fmt.Sprintf("echoed %d datagrams", n))
		fmt.Printf("request %s: echoed %d datagrams\n", ch.Info().SessionID, n)
	})
}

// udpOptions declares the diagnostic's transport and the role this
// dedicated stream was authorized for.
func udpOptions(c *clientcfg.Client, role protocol.Role) holepunch.Options {
	opts := holepunch.Options{Env: c.Env, Sockets: c.Sockets, ExpectRole: role, TransportMode: mode}
	if !c.InteractiveOnly {
		opts.Mode = protocol.ModeBackground
	}
	return opts
}

// echo returns the punched peer's datagrams until ctx ends or the path is
// idle for idleLimit; it returns how many it echoed.
func echo(ctx context.Context, s *holepunch.Session) int {
	pc := s.FilterResidual(s.PacketConn())
	peer := s.Result().Path.RemoteAddr
	restore := life.InterruptRead(ctx, pc)
	defer func() { _ = restore() }()
	buf := make([]byte, 2048)
	n := 0
	for {
		if err := pc.SetReadDeadline(time.Now().Add(idleLimit)); err != nil || ctx.Err() != nil {
			return n
		}
		k, from, err := pc.ReadFrom(buf)
		if err != nil {
			return n
		}
		if !fromPeer(from, peer) || !bytes.HasPrefix(buf[:k], []byte(pingMagic)) {
			continue
		}
		if _, err := pc.WriteTo(buf[:k], from); err != nil {
			return n
		}
		n++
	}
}

func runProbe(args []string) error {
	var (
		cf       clientcfg.Flags
		id       string
		count    int
		interval time.Duration
	)
	fs := flag.NewFlagSet("holepunch-diag probe", flag.ContinueOnError)
	cf.Register(fs)
	fs.StringVar(&id, "id", "", "echo host ID to probe (required)")
	fs.IntVar(&count, "count", 5, "datagrams to send over the punched path")
	fs.DurationVar(&interval, "interval", 500*time.Millisecond, "time between datagrams")
	c, err := newClient(fs, &cf, args)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if id == "" || count < 1 || interval <= 0 {
		return errors.New("-id is required, -count and -interval must be positive")
	}
	ctx, stop := cli.SignalContext()
	defer stop()
	start := time.Now()
	opts := udpOptions(c, protocol.RoleInitiator)
	ch, err := c.Open(ctx, client.OpenRequest{HostID: id})
	if err != nil {
		return err
	}
	s, err := holepunch.Punch(ctx, ch.Signal, opts)
	if err != nil {
		return fmt.Errorf("punch failed after %v: %w", time.Since(start).Round(time.Millisecond), err)
	}
	defer func() { _ = s.Close() }()
	report(os.Stdout, ch.Info(), s)
	return ping(ctx, os.Stdout, s, count, interval)
}

// ping sends count datagrams over the punched path and prints each
// round-trip time.
func ping(ctx context.Context, w io.Writer, s *holepunch.Session, count int, interval time.Duration) error {
	pc := s.FilterResidual(s.PacketConn())
	peer := net.UDPAddrFromAddrPort(s.Result().Path.RemoteAddr)
	buf := make([]byte, 2048)
	lost := 0
	for seq := range count {
		if seq > 0 && !pause(ctx, interval) {
			break
		}
		msg := binary.BigEndian.AppendUint32([]byte(pingMagic), uint32(seq))
		sent := time.Now()
		if _, err := pc.WriteTo(msg, peer); err != nil {
			return err
		}
		if err := awaitEcho(pc, buf, msg, s.Result().Path.RemoteAddr, sent.Add(time.Second)); err != nil {
			lost++
			_, _ = fmt.Fprintf(w, "seq=%d lost (%v)\n", seq, err)
			continue
		}
		_, _ = fmt.Fprintf(w, "seq=%d rtt=%v\n", seq, time.Since(sent).Round(10*time.Microsecond))
	}
	_, _ = fmt.Fprintf(w, "%d sent, %d lost\n", count, lost)
	return nil
}

// awaitEcho reads until the echo of msg arrives from peer or the deadline
// passes.
func awaitEcho(pc net.PacketConn, buf, msg []byte, peer netip.AddrPort, deadline time.Time) error {
	if err := pc.SetReadDeadline(deadline); err != nil {
		return err
	}
	defer func() { _ = pc.SetReadDeadline(time.Time{}) }()
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if fromPeer(from, peer) && bytes.Equal(buf[:n], msg) {
			return nil
		}
	}
}

func fromPeer(from net.Addr, peer netip.AddrPort) bool {
	ap, err := netip.ParseAddrPort(from.String())
	return err == nil && ap.Addr().Unmap() == peer.Addr().Unmap() && ap.Port() == peer.Port()
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// report prints how the session's punch went.
func report(w io.Writer, info proto.SessionInfo, s *holepunch.Session) {
	printf := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
	res, diag := s.Result(), s.Diagnostics()
	printf("session %s (%s) request=%s host=%s dialer=%s\n", res.SessionID, res.Role, info.SessionID, info.HostID, info.DialerID)
	printf("  path      %s %s %v -> %v, variant %s, %d round(s)\n", res.Path.Kind, res.Path.Family, res.Path.LocalAddr, res.Path.RemoteAddr, res.Variant, res.Rounds)
	for _, p := range res.ExtraPaths {
		printf("  extra     %s %s %v -> %v\n", p.Kind, p.Family, p.LocalAddr, p.RemoteAddr)
	}
	printf("  timing    probe %v, summary %v, go %v, punch %v, handover %v, total %v\n",
		res.Timing.Probe, res.Timing.SummaryWait, res.Timing.GoWait, res.Timing.Punch, res.Timing.Handover, res.Timing.Total)
	for _, t := range diag.Self {
		printf("  self  %-5s %s\n", t.Family, traits(t))
	}
	for _, t := range diag.Peer {
		printf("  peer  %-5s %s\n", t.Family, traits(t))
	}
	printf("  control   rtt %v\n", diag.RTT)
	printf("  keepalive every %v, dead after %v (%s)\n", res.Path.Keepalive.Interval, res.Path.Keepalive.Timeout, res.Path.Keepalive.Reason)
	if len(diag.Warn) > 0 {
		printf("  warnings  %v\n", diag.Warn)
	}
}

// traits formats the NAT traits of one family.
func traits(t protocol.Traits) string {
	return fmt.Sprintf("public %v, mapping %v, filtering %v, allocation %v (step %d), hairpin %v, cgnat %v, no NAT %v",
		t.PublicIP, t.Mapping, t.Filtering, t.PortAlloc, t.PortStep, t.Hairpin, t.CGNAT, t.NoNAT)
}
