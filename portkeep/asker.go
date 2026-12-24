package portkeep

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/protocol"
)

// Asker has a [Checker] find out whether strangers reach a port that the
// program has opened itself, one with a mapping in the router say. [TCP] and
// [UDP] do this for the ports they keep. Use one Asker for each port, a TCP
// and a UDP port of the same number being two, from the time the port is
// opened. The program accepts connections and reads datagrams as before, but
// shows them to FilterConn or FilterPacket, which pick out the probe, and
// calls Contacted for the addresses the port sends to.
//
// Set the fields before use. The methods are safe for concurrent use. An
// Asker starts no goroutine and has nothing to close.
type Asker struct {
	// Network resolves the names in Checkers. It is required unless
	// DialChecker is set.
	Network holepunch.Network

	// ListenTCP opens the TCP port the checkers are asked from. A nil function
	// selects tcpsock.Listen.
	//holepunch:callback
	ListenTCP func(ctx context.Context, local netip.AddrPort) (Endpoint, error)

	// DialChecker is as in [Config].
	//holepunch:callback
	DialChecker func(ctx context.Context, checker string) (net.Conn, error)

	// Checkers are the addresses, host:port, of the servers, asked in turn
	// until one gets in.
	Checkers []string

	contacts contacts

	mu      sync.Mutex // guards the fields below; a leaf
	busy    bool
	pending *probe
	past    *probe // the one before, until the next
	replies map[netip.Addr]reply
}

// Check has the checkers try to reach the port at its outside address.
// network is "tcp" or "udp". local is the address of this host the checkers
// are asked from, on another port; an unspecified one, or the zero value,
// stands for the outbound address.
//
// The result is true only if a probe from an address the port never contacted
// arrived at one of the filters, and false if nothing answered at outside; the
// caller then has to know that outside was the port's address all the time.
// Every other outcome is unknown and comes with an error. A checker that got
// in proves nothing new for 10 minutes, because the port answered it. Check
// takes at most 15 s per checker, and only one can run at a time.
func (a *Asker) Check(ctx context.Context, network string, outside netip.AddrPort, local netip.Addr) (protocol.Tri, error) {
	var proto byte
	switch network {
	case "tcp":
		proto = protoTCP
	case "udp":
		proto = protoUDP
	default:
		return protocol.TriUnknown, fmt.Errorf("portkeep: network %q is neither tcp nor udp", network)
	}
	switch {
	case len(a.Checkers) == 0:
		return protocol.TriUnknown, errors.New("portkeep: no checker")
	case a.DialChecker == nil && life.IsNil(a.Network):
		return protocol.TriUnknown, errors.New("portkeep: Asker.Network is nil")
	case !outside.IsValid() || outside.Port() == 0:
		return protocol.TriUnknown, errors.New("portkeep: no outside address")
	}
	outside = netaddr.Unmap(outside)
	if !local.IsValid() {
		local = netip.IPv4Unspecified()
		if outside.Addr().Is6() {
			local = netip.IPv6Unspecified()
		}
	}
	if !a.begin() {
		return protocol.TriUnknown, errors.New("portkeep: a check is already running")
	}
	defer a.end()
	return a.checkAll(ctx, proto, outside, local.Unmap())
}

func (a *Asker) begin() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy {
		return false
	}
	a.busy = true
	return true
}

func (a *Asker) end() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.busy = false
}

// Contacted notes that the port sends to ip. The NAT may from then on admit
// ip and nobody else, so that a checker there proves nothing. Answers to the
// probes themselves need not be told.
func (a *Asker) Contacted(ip netip.Addr) { a.contacts.add(ip.Unmap().WithZone("")) }

// FilterConn takes a connection the port accepted, before anything was read
// from it. If it is the probe of the check that is running, FilterConn
// answers and closes it and returns nil. Any other connection it returns for
// use, with nothing lost: at once and untouched, unless it comes from the very
// address and port the checker announced. Such a one is read for up to 5 s,
// until it differs from a probe; what was read comes first when the result is
// read, and its deadlines are cleared. When ctx ends meanwhile, the
// connection is closed and the result nil.
func (a *Asker) FilterConn(ctx context.Context, conn net.Conn) net.Conn {
	from := netaddr.Canon(netaddr.AddrPortOf(conn.RemoteAddr()))
	p := a.expected(from)
	if p == nil {
		return conn
	}
	stop := life.OnDone(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	b, want := make([]byte, 0, probeLen), appendProbe(nil, probeMagic, p.theirs)
	for len(b) < probeLen {
		n, err := conn.Read(b[len(b):probeLen])
		b = b[:len(b)+n]
		if bytes.HasPrefix(want, b) && err == nil {
			continue
		}
		if !stop() {
			return nil // ctx ended and conn is closed
		}
		_ = conn.SetDeadline(time.Time{})
		if len(b) == 0 {
			return conn
		}
		return &replayConn{Conn: conn, head: b}
	}
	defer func() { _ = conn.Close() }()
	p.arrive(from)
	a.answered(p, from)
	if _, err := conn.Write(appendProbe(b[:0], replyMagic, p.ours)); err == nil {
		_, _ = conn.Read(b[:1]) // until the checker has read it and hangs up
	}
	return nil
}

// replayConn is a connection of which head was read already.
type replayConn struct {
	net.Conn
	mu   sync.Mutex // guards head; a leaf
	head []byte
}

func (c *replayConn) Read(b []byte) (int, error) {
	if n := c.replay(b); n > 0 || len(b) == 0 {
		return n, nil
	}
	return c.Conn.Read(b)
}

func (c *replayConn) replay(b []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := copy(b, c.head)
	c.head = c.head[n:]
	return n
}

// FilterPacket takes a datagram the port received from from. It reports
// whether that belongs to a check and is not for the program. If reply is not
// nil, the program has to send it to from out of the port. b is not kept.
func (a *Asker) FilterPacket(b []byte, from netip.AddrPort) (reply []byte, probe bool) {
	if len(b) != probeLen || string(b[:len(probeMagic)]) != probeMagic {
		return nil, false
	}
	from = netaddr.Canon(from)
	a.mu.Lock()
	p, past := a.pending, a.past
	a.mu.Unlock()
	theirs := token(b[len(probeMagic):])
	if past != nil && past.proto == protoUDP && past.theirs == theirs {
		return nil, true // a repetition
	}
	if p == nil || p.proto != protoUDP || p.theirs != theirs {
		return nil, false
	}
	p.arrive(from)
	a.answered(p, from)
	return appendProbe(nil, replyMagic, p.ours), true
}

// probe is one the port waits for.
type probe struct {
	from    netip.AddrPort // announced
	outside netip.AddrPort // where it is sent to
	ours    token          // sent back
	theirs  token          // expected
	arrived chan netip.AddrPort
	proto   byte
}

// arrive tells the check that the probe came in.
func (p *probe) arrive(from netip.AddrPort) {
	select {
	case p.arrived <- from:
	default:
	}
}

// expected returns the TCP probe that is waited for when from is the address
// its checker announced.
func (a *Asker) expected(from netip.AddrPort) *probe {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil || a.pending.proto != protoTCP || a.pending.from != from {
		return nil
	}
	return a.pending
}

func (a *Asker) expect(p *probe) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending, a.past = p, nil
}

// finished ends the wait for the probe, whose repetitions may still come.
func (a *Asker) finished() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending, a.past = nil, a.pending
}

// reply is what the port sent to a checker.
type reply struct {
	outside netip.AddrPort
	at      time.Time
}

// answered notes that the port sends a reply to from: for a while the NAT
// may let that address in at the same outside address, stranger or not.
func (a *Asker) answered(p *probe, from netip.AddrPort) {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	maps.DeleteFunc(a.replies, func(_ netip.Addr, r reply) bool { return now.Sub(r.at) >= probeMemory })
	if a.replies == nil {
		a.replies = make(map[netip.Addr]reply)
	}
	a.replies[from.Addr()] = reply{p.outside, now}
}

// remembered reports whether the NAT may still know ip from the last check.
func (a *Asker) remembered(ip netip.Addr, outside netip.AddrPort) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.replies[ip]
	return ok && r.outside == outside && time.Since(r.at) < probeMemory
}

// checkAll asks the checkers in turn until one gets in. One that does not is
// believed only when no other does.
func (a *Asker) checkAll(ctx context.Context, proto byte, outside netip.AddrPort, local netip.Addr) (protocol.Tri, error) {
	result := protocol.TriUnknown
	var errs []error
	for _, checker := range a.Checkers {
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		got, err := a.checkWith(cctx, checker, proto, outside, local)
		cancel()
		switch got {
		case protocol.TriTrue:
			return got, nil
		case protocol.TriFalse:
			result = got
		case protocol.TriUnknown:
			errs = append(errs, fmt.Errorf("portkeep: checker %s: %w", checker, err))
		}
	}
	if result == protocol.TriFalse {
		return result, nil
	}
	return result, errors.Join(errs...)
}

// checkWith has one checker try outside. An error comes with an unknown
// result.
func (a *Asker) checkWith(ctx context.Context, checker string, proto byte, outside netip.AddrPort, local netip.Addr) (protocol.Tri, error) {
	conn, err := a.dialChecker(ctx, checker, local)
	if err != nil {
		return protocol.TriUnknown, err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return protocol.TriUnknown, err
	}
	stop := life.OnDone(ctx, func() { _ = conn.Close() })
	defer stop()

	p := &probe{proto: proto, outside: outside, ours: newToken(), arrived: make(chan netip.AddrPort, 1)}
	req := append(append(make([]byte, 0, requestLen), requestMagic...), proto)
	req = append(appendAddr(req, outside), p.ours[:]...)
	if _, err := conn.Write(req); err != nil {
		return protocol.TriUnknown, err
	}
	var offer [offerLen]byte
	if _, err := io.ReadFull(conn, offer[:]); err != nil {
		return protocol.TriUnknown, err
	}
	switch offer[0] {
	case offerReady:
	case offerRefused:
		return protocol.TriUnknown, errors.New("it does not try this address")
	default:
		return protocol.TriUnknown, errors.New("it cannot try now")
	}
	p.from, p.theirs = parseAddr(offer[1:]), token(offer[1+addrLen:])
	if p.from.Addr().IsUnspecified() {
		p.from = netip.AddrPortFrom(netaddr.Canon(netaddr.AddrPortOf(conn.RemoteAddr())).Addr(), p.from.Port())
	}
	if err := a.uninvolved(p.from.Addr(), outside.Addr()); err != nil {
		return protocol.TriUnknown, err
	}
	if a.remembered(p.from.Addr(), outside) {
		return protocol.TriUnknown, fmt.Errorf("the port answered %v less than %v ago", p.from.Addr(), probeMemory)
	}
	a.expect(p)
	defer a.finished()
	if _, err := conn.Write([]byte{readyByte}); err != nil {
		return protocol.TriUnknown, err
	}
	result := offer[:1]
	_, err = io.ReadFull(conn, result)
	select {
	case from := <-p.arrived:
		if from.Addr() != p.from.Addr() {
			return protocol.TriUnknown, fmt.Errorf("the probe came from %v and not from %v (Checker.Public)", from.Addr(), p.from.Addr())
		}
		if err := a.uninvolved(from.Addr(), outside.Addr()); err != nil {
			return protocol.TriUnknown, err
		}
		return protocol.TriTrue, nil // seen here, whatever the checker says
	default:
	}
	if err != nil {
		return protocol.TriUnknown, err
	}
	switch result[0] {
	case resultUnreachable:
		return protocol.TriFalse, nil
	case resultReached, resultOther:
		return protocol.TriUnknown, fmt.Errorf("something other than this port answers at %v", outside)
	default:
		return protocol.TriUnknown, errors.New("it could not try")
	}
}

// uninvolved says why a probe from ip would prove nothing about strangers.
func (a *Asker) uninvolved(ip, outside netip.Addr) error {
	switch {
	case ip == outside:
		return errors.New("it is behind the same outside address")
	case netaddr.ScopeOf(ip) != netaddr.ScopeOf(outside):
		return fmt.Errorf("its address %v is not in the same network as %v", ip, outside)
	case !a.contacts.stranger(ip):
		return fmt.Errorf("the port has been in contact with %v", ip)
	}
	return nil
}

func (a *Asker) dialChecker(ctx context.Context, checker string, local netip.Addr) (conn net.Conn, err error) {
	if dial := a.DialChecker; dial != nil {
		perr := life.Safe("portkeep.DialChecker", func() { conn, err = dial(ctx, checker) })
		if err = cmp.Or(perr, err); err == nil && life.IsNil(conn) {
			err = errors.New("DialChecker returned no connection")
		}
		return conn, err
	}
	cfg := Config{Network: a.Network, ListenTCP: a.ListenTCP, Local: netip.AddrPortFrom(local, 0)}
	if local, err = cfg.outbound(ctx); err != nil {
		return nil, err
	}
	remote, err := cfg.resolve(ctx, checker, local)
	if err != nil {
		return nil, err
	}
	e, err := cfg.listenTCP(ctx, netip.AddrPortFrom(local, 0))
	if err != nil {
		return nil, err
	}
	defer func() { _ = e.Close() }() // the connection stays
	return e.DialContext(ctx, remote)
}
