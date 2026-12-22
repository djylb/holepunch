package portkeep

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/ratelimit"
	"github.com/djylb/holepunch/internal/tcpserve"
	"github.com/djylb/holepunch/udpsock"
)

// Checker is the other side of the reachability check: a server that tries
// to reach a port when the host that keeps it asks. Run it on an address the
// ports never contact otherwise, so not where their observer is. The request
// itself comes from another port of the host; on a checker with two addresses
// set Local to the one that takes no requests, and even a NAT that admits
// whomever any port of the host has contacted is told apart.
//
// It connects back to the address the request came from and to no other,
// unless AllowTarget says so, sends 24 bytes over TCP or a few datagrams of that
// size, and learns nothing but whether the port answered.
type Checker struct {
	// Network opens the UDP sockets of the probes. It is required.
	Network holepunch.Network

	// ListenTCP opens the TCP ports of the probes. A nil function selects
	// tcpsock.Listen.
	//holepunch:callback
	ListenTCP func(ctx context.Context, local netip.AddrPort) (Endpoint, error)

	// AllowTarget says whether to try target for a request from client. A nil
	// function admits only the client's own address, on any port.
	//holepunch:callback
	AllowTarget func(client netip.Addr, target netip.AddrPort) bool

	// Local is the address probes are sent from. The zero value takes the
	// one the request arrived at. A private one needs Public as well.
	Local netip.Addr

	// Public is the address the ports see probes come from, when a
	// translation in front of the checker makes that another one than its
	// clients connect to, or than Local. The translation must keep the port.
	// The zero value says that there is none: ports see Local, or else the
	// address they connected to.
	Public netip.Addr

	// MaxConns bounds the checks at a time. Default 64, and an eighth of it
	// per IPv4 address or IPv6 /64.
	MaxConns int
}

// Requests per source: a few in a row, then one per second.
const (
	checkerRequests = 6
	checkerSources  = 4096
	datagrams       = 5
	datagramGap     = 500 * time.Millisecond
)

// Serve answers check requests on ln until ln is closed, or fails for good,
// and returns that error. No connection and no probe is left then. It does
// not close ln.
func (c *Checker) Serve(ln net.Listener) error {
	if err := c.validate(); err != nil {
		return err
	}
	total := cmp.Or(c.MaxConns, 64)
	start := time.Now()
	sources := ratelimit.NewPrefixes(ratelimit.Rate{PerSec: 1, Burst: checkerRequests}, checkerSources)
	return tcpserve.Serve(ln, tcpserve.Limits{Conns: total, PerSource: max(1, total/8)}, func(ctx context.Context, conn net.Conn) {
		if sources.Allow(netaddr.Canon(netaddr.AddrPortOf(conn.RemoteAddr())).Addr(), int64(time.Since(start))) {
			_ = c.ServeConn(ctx, conn)
		}
	})
}

func (c *Checker) validate() error {
	switch {
	case life.IsNil(c.Network):
		return errors.New("portkeep: Checker.Network is nil")
	case c.MaxConns < 0:
		return errors.New("portkeep: negative Checker.MaxConns")
	case c.Local.IsValid() && c.Local.IsUnspecified():
		return errors.New("portkeep: Checker.Local is unspecified")
	case c.Local.IsValid() && !c.Public.IsValid() && !netaddr.Public(c.Local):
		// Without it the asker takes the probe for a visitor.
		return fmt.Errorf("portkeep: Checker.Local %v is private: set Public to the address ports see", c.Local)
	}
	return nil
}

// ServeConn answers the one check request on conn, for requests that come
// over a connection of the caller's own, encrypted or authenticated say. The
// caller bounds the number of requests and closes conn. It takes 15 s at
// most.
func (c *Checker) ServeConn(ctx context.Context, conn net.Conn) error {
	if err := c.validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	restore := life.InterruptDeadline(ctx, conn.SetDeadline)
	err := c.serve(ctx, conn)
	return errors.Join(err, restore())
}

func (c *Checker) serve(ctx context.Context, conn net.Conn) error {
	var req [requestLen]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return err
	}
	b := req[len(requestMagic):]
	proto, target, theirs := b[0], parseAddr(b[1:]), token(b[1+addrLen:])
	if string(req[:len(requestMagic)]) != requestMagic || proto != protoTCP && proto != protoUDP {
		return errors.New("portkeep: not a check request")
	}
	client := netaddr.Canon(netaddr.AddrPortOf(conn.RemoteAddr())).Addr()
	allowed := target.Addr() == client
	if c.AllowTarget != nil {
		if perr := life.Safe("Checker.AllowTarget", func() { allowed = c.AllowTarget(client, target) }); perr != nil {
			return perr
		}
	}
	offer := make([]byte, 0, offerLen)
	// Loopback is this host's own: only for those who are on it.
	usable := netaddr.UsableTarget(target) || target.Port() != 0 && target.Addr().IsLoopback() && client.IsLoopback()
	if !allowed || !usable {
		_, err := conn.Write(append(offer, offerRefused)[:offerLen])
		return err
	}
	local := c.Local
	if !local.IsValid() {
		local = netaddr.Unmap(netaddr.AddrPortOf(conn.LocalAddr())).Addr()
	}
	try, err := c.prober(ctx, proto, netip.AddrPortFrom(local, 0))
	if err != nil {
		_, werr := conn.Write(append(offer, offerFailed)[:offerLen])
		return errors.Join(err, werr)
	}
	defer try.close()
	ours := newToken()
	from := c.Public
	if !from.IsValid() {
		from = c.Local // or unspecified: where the asker connected to
	}
	offer = appendAddr(append(offer, offerReady), netip.AddrPortFrom(from, try.local().Port()))
	if _, err := conn.Write(append(offer, ours[:]...)); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, req[:1]); err != nil {
		return err
	}
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	result := try.probe(pctx, target, ours, theirs)
	_, err = conn.Write([]byte{result})
	return err
}

// prober is a port to send one probe from.
type prober interface {
	local() netip.AddrPort
	probe(ctx context.Context, target netip.AddrPort, ours, theirs token) (result byte)
	close()
}

func (c *Checker) prober(ctx context.Context, proto byte, local netip.AddrPort) (prober, error) {
	cfg := Config{Network: c.Network, ListenTCP: c.ListenTCP}
	if cfg.ListenTCP == nil {
		cfg.ListenTCP = listenSystem
	}
	if proto == protoTCP {
		e, err := cfg.listenTCP(ctx, local)
		if err != nil {
			return nil, err
		}
		return tcpProber{e}, nil
	}
	pc, err := cfg.listenUDP(ctx, local)
	if err != nil {
		return nil, err
	}
	return udpProber{pc}, nil
}

// dialResult tells a target that cannot be reached from a checker that
// cannot reach anything. "Network unreachable" is mostly the checker's own
// lack of a route, so it counts as the latter.
func dialResult(err error) byte {
	if e, ok := errors.AsType[syscall.Errno](err); ok && (e == syscall.ENETUNREACH || e == errWSAENETUNREACH) {
		return resultFailed
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || udpsock.IsICMPReport(err) {
		return resultUnreachable
	}
	return resultFailed
}

// errWSAENETUNREACH is what Windows returns; package syscall has an invented
// value there and no other system uses this one.
const errWSAENETUNREACH syscall.Errno = 10051

type tcpProber struct{ e Endpoint }

func (p tcpProber) local() netip.AddrPort { return p.e.LocalAddr() }
func (p tcpProber) close()                { _ = p.e.Close() }

func (p tcpProber) probe(ctx context.Context, target netip.AddrPort, ours, theirs token) byte {
	c, err := p.e.DialContext(ctx, target)
	if err != nil {
		return dialResult(err)
	}
	defer func() { _ = c.Close() }()
	stop := life.OnDone(ctx, func() { _ = c.Close() })
	defer stop()
	b := make([]byte, probeLen)
	if _, err := c.Write(appendProbe(b[:0], probeMagic, ours)); err != nil {
		return resultOther
	}
	if _, err := io.ReadFull(c, b); err != nil || !bytes.Equal(b, appendProbe(nil, replyMagic, theirs)) {
		return resultOther
	}
	return resultReached
}

type udpProber struct{ pc net.PacketConn }

func (p udpProber) local() netip.AddrPort { return netaddr.AddrPortOf(p.pc.LocalAddr()) }
func (p udpProber) close()                { _ = p.pc.Close() }

func (p udpProber) probe(ctx context.Context, target netip.AddrPort, ours, theirs token) byte {
	out, want := appendProbe(nil, probeMagic, ours), appendProbe(nil, replyMagic, theirs)
	stop := life.OnDone(ctx, p.close)
	defer stop()
	buf := make([]byte, maxDatagram)
	sent := false
	for range datagrams {
		if _, err := p.pc.WriteTo(out, netaddr.UDPAddr(target)); err == nil {
			sent = true
		}
		_ = p.pc.SetReadDeadline(time.Now().Add(datagramGap))
		for {
			n, from, err := p.pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return resultFailed
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				if !sleep(ctx, datagramGap/10) { // an ICMP report, or a broken socket
					return resultFailed
				}
				break
			}
			if ap := netaddr.Canon(netaddr.AddrPortOf(from)); ap == target && bytes.Equal(buf[:n], want) {
				return resultReached
			}
		}
	}
	if !sent {
		return resultFailed
	}
	return resultUnreachable
}
