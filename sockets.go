package holepunch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/nat"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/udpsock"
	"github.com/djylb/timeshim"
)

// Socket limits.
const (
	primaryRecvBuffer = 1 << 20   // primary, second and sibling sockets
	extraRecvBuffer   = 256 << 10 // round sockets only receive replies
	readBufferSize    = 2048      // larger than any holepunch datagram (1069 B)
	writeDeadline     = 100 * time.Millisecond
	extraPortLo       = 20000 // extra sockets bind a random port in [20000, 60000) first
	extraPortHi       = 60000
	extraBindTries    = 3
	winnerReadJoin    = time.Second
	writeTurnWait     = time.Second
	preRateBurst      = 8000 // per-socket pre-AEAD token bucket
	preRatePerSec     = 4000
)

// Fault-injection points of the socket layer.
const (
	fiProbeBind      = "probe.bind"
	fiReadloopPacket = "readloop.packet"
)

// aLongTimeAgo is the past deadline that interrupts a blocked read.
var aLongTimeAgo = time.Unix(1, 0)

var (
	errDetached  = errors.New("holepunch: socket handed over")
	errNoSockets = errors.New("holepunch: socket budget exhausted")
)

// udpSock is one socket of the session. The session group owns its conn
// until the handover disowns the winner. Its read loop is the only reader;
// every write goes through the sender, which holds the socket's write turn
// for the duration of the hop-limit change and the write.
type udpSock struct {
	conn  net.PacketConn
	owner *connOwner // the session group's handle on conn
	fam   protocol.Family
	local netip.AddrPort

	turn     chan struct{} // the write turn: one write (and hop change) at a time
	hop      hopCtl
	curHop   int   // guarded by the turn; 0 = the value recorded at creation
	id       uint8 // header sock value: family<<7 | index
	detached bool  // guarded by the turn
	noLowTTL atomic.Bool

	// Flow state is guarded by the write turn.
	op     *opener
	opened map[netip.AddrPort]struct{}
	obuf   []byte

	stopping atomic.Bool   // set by stopRead: a read timeout now ends the loop
	readDone chan struct{} // closed when the read loop returns

	rate bucket // the pre-AEAD rate limit, touched by the read loop only
}

// hopCtl sets the unicast TTL of one socket: through HopLimiter when the conn
// implements it, else through udpsock (syscall.Conn). orig is the value
// found at creation, restored before the handover.
type hopCtl struct {
	hl     HopLimiter
	conn   net.PacketConn // the socket, set without a HopLimiter
	panics *atomic.Int64  // the session's callback panics, which a panicking conn method adds to
	orig   int
	ok     bool
}

func newHopCtl(conn net.PacketConn, panics *atomic.Int64) hopCtl {
	h := hopCtl{panics: panics}
	if sc, ok := conn.(*sharedConn); ok && !sc.sh.hop.ok {
		return h // the shared socket cannot set its TTL
	}
	if hl, ok := conn.(HopLimiter); ok {
		h.hl, h.ok = hl, true
		return h
	}
	// The conn's SyscallConn and LocalAddr are the Network's code.
	var err error
	if p := life.Safe("hoplimit", func() { h.orig, err = udpsock.HopLimit(conn) }); p != nil || err != nil {
		if p != nil {
			panics.Add(1)
		}
		return hopCtl{panics: panics}
	}
	h.conn, h.ok = conn, true
	return h
}

// set applies hops; 0 restores the original value. A panic in a user
// HopLimiter is an error of the call, counted as a callback panic.
func (h *hopCtl) set(hops int) error {
	if !h.ok {
		return errLowTTLUnavailable
	}
	if h.hl != nil {
		var err error
		if p := life.Safe("hoplimiter", func() { err = h.hl.SetHopLimit(hops) }); p != nil {
			h.panics.Add(1)
			return p
		}
		return err
	}
	v := hops
	if hops == 0 {
		v = h.orig
	}
	var err error
	if p := life.Safe("hoplimit", func() { err = udpsock.SetHopLimit(h.conn, v) }); p != nil {
		h.panics.Add(1)
		return p
	}
	return err
}

var errLowTTLUnavailable = errors.New("holepunch: low TTL unavailable")

// acquire takes the write turn; it fails when ctx ends first.
func (s *udpSock) acquire(ctx context.Context) error {
	select {
	case s.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (s *udpSock) releaseTurn() { <-s.turn }

// write sends pkt to `to` with hops (0: normal TTL) under the write turn.
func (s *udpSock) write(ctx context.Context, pkt []byte, to netip.AddrPort, hops int) (attempted bool, err error) {
	if err := s.acquire(ctx); err != nil {
		return false, err
	}
	defer s.releaseTurn()
	if s.detached {
		return false, errDetached
	}
	if hops > 0 && s.noLowTTL.Load() {
		hops = 0
	}
	if hops != s.curHop {
		if herr := s.hop.set(hops); herr != nil {
			if hops == 0 {
				return false, fmt.Errorf("restore hop limit: %w", herr)
			}
			s.noLowTTL.Store(true)
		} else {
			s.curHop = hops
		}
	}
	if err := s.conn.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		return false, err
	}
	if err := context.Cause(ctx); err != nil {
		return false, err
	}
	pkt, _ = s.form(pkt, to)
	w, ok := s.conn.(interface {
		WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
	})
	var n int
	if ok {
		n, err = w.WriteToUDPAddrPort(pkt, to)
	} else {
		n, err = s.conn.WriteTo(pkt, netaddr.UDPAddr(to))
	}
	if err == nil && n != len(pkt) {
		err = io.ErrShortWrite
	}
	if err == nil && s.curHop == 0 {
		s.noteOpened(to)
	}
	return true, err
}

// detach marks the socket handed over (finish step 1): it waits for a write
// in progress, then refuses every later one. It reports false when a write
// did not finish within writeTurnWait.
func (s *udpSock) detach() bool {
	t := time.NewTimer(writeTurnWait)
	defer t.Stop()
	select {
	case s.turn <- struct{}{}:
	case <-t.C:
		return false
	}
	s.detached = true
	<-s.turn
	return true
}

// stopRead interrupts the read loop of the winning socket (finish step 2):
// the past deadline wakes the blocked read and the stopping flag makes the
// loop return instead of clearing it.
func (s *udpSock) stopRead() {
	s.stopping.Store(true)
	_ = s.conn.SetReadDeadline(aLongTimeAgo)
}

// readDatagram reads a bounded datagram and its canonical source address.
func readDatagram(pc net.PacketConn, buf []byte) (int, netip.AddrPort, error) {
	var n int
	var from netip.AddrPort
	var err error
	if r, ok := pc.(addrPortReader); ok {
		n, from, err = r.ReadFromUDPAddrPort(buf)
		from = netaddr.Canon(from)
	} else {
		var addr net.Addr
		n, addr, err = pc.ReadFrom(buf)
		from, _ = netaddr.FromNetAddr(addr)
	}
	if n < 0 || n > len(buf) {
		return 0, from, io.ErrUnexpectedEOF
	}
	return n, from, err
}

// receive borrows buf for a dedicated socket. A shared reader already owns
// the datagram and classified its ciphertext under the physical socket limit.
func (s *udpSock) receive(buf []byte) receivedDatagram {
	if shared, ok := s.conn.(*sharedConn); ok {
		return shared.receive()
	}
	n, from, err := readDatagram(s.conn, buf)
	return receivedDatagram{buf: buf[:n], from: from, err: err}
}

// readLoop is the socket's only reader (no polling, no AfterFunc).
// A losing socket's loop ends when the session group closes the socket;
// the winner's ends on stopRead. A read timeout the library did not ask for
// is cleared. An ICMP report — Windows delivers them on
// unconnected sockets too, as WSAECONNRESET or WSAENETRESET — is a soft
// signal about an earlier datagram, never a reason to stop reading; nor is
// a datagram larger than the buffer, which Windows reports as an error
// where Unix truncates it: it is no holepunch packet, and anyone can send
// one. Any other error ends the loop and removes the socket from the
// candidates.
func (s *udpSock) readLoop(sink packetSink, cnt *famCounters) {
	defer close(s.readDone)
	buf := make([]byte, readBufferSize)
	// Clearing an unexpected timeout can overwrite a concurrent stopRead.
	// Recheck before entering any further blocking read.
	for !s.stopping.Load() {
		d := s.receive(buf)
		if s.stopping.Load() {
			return
		}
		if err := d.err; err != nil {
			var ne net.Error
			switch {
			case errors.As(err, &ne) && ne.Timeout() || errors.Is(err, os.ErrDeadlineExceeded):
				if s.conn.SetReadDeadline(time.Time{}) == nil {
					continue
				}
			case udpsock.IsICMPReport(err):
				sink.noteICMP(s)
				continue
			case udpsock.IsTruncated(err):
				cnt.drop(dropForeign)
				continue
			}
			sink.readFailed(s)
			return
		}
		if faultinject.Point(fiReadloopPacket) != nil {
			continue
		}
		sink.dispatch(s, d.buf[:min(len(d.buf), readBufferSize)], d.from, d.opened)
	}
}

// preRateAllow takes a token of the socket's pre-AEAD rate limit; read loop
// only.
func (s *udpSock) preRateAllow(now time.Time) bool { return s.rate.take(now, 0) }

// packetSink is where a socket's read loop delivers every datagram, every
// ICMP report and the read error that ends it. The runtime implements it.
type packetSink interface {
	dispatch(s *udpSock, pkt []byte, from netip.AddrPort, opened *openedPacket)
	noteICMP(s *udpSock)
	readFailed(s *udpSock)
}

// poolDeps are the session's parts the socket pool uses: the session group
// that owns every socket and runs its read loop, the Network sockets are
// bound on, the per-family counters, the
// pacer drawing extra ports, the callback panic counter and the read loops'
// sink.
type poolDeps struct {
	op     *opener
	g      *life.Group
	netw   Network
	pace   *pacer
	cnt    [2]*famCounters // by Family.Index
	panics *atomic.Int64
	sink   packetSink
	pin    pinSpec
}

// pinSpec is the pinned port of the primary sockets: Options.Sockets.LocalPort (0:
// none), the session's SharedPorts (nil: none) and the session codec its
// members classify with.
type pinSpec struct {
	clock  timeshim.Clock
	shared *SharedPorts
	codec  *udpwire.Codec
	port   uint16
}

// socketPool holds every socket of the session, indexed by family, role in
// the session and local address. It enforces the socket budget.
type socketPool struct {
	poolDeps

	mu        sync.Mutex
	all       []*udpSock
	byLocal   map[netip.AddrPort]*udpSock
	extras    [2][]*udpSock
	nextIndex [2]uint8
	limit     int // MaxSockets of the merged policy, then of the session budget
	outbound  [2]netip.Addr
	sole      [2]netip.Addr // the host's only LAN address of a family
}

func famNetwork(f protocol.Family) string { return string(f) }

func newSocketPool(d poolDeps, limit int) *socketPool {
	return &socketPool{poolDeps: d, byLocal: map[netip.AddrPort]*udpSock{}, limit: limit,
		nextIndex: [2]uint8{nat.IndexFirstExtra, nat.IndexFirstExtra}}
}

// setLimit lowers the socket budget (session budget after the summary).
func (p *socketPool) setLimit(n int) {
	p.mu.Lock()
	p.limit = n
	p.mu.Unlock()
}

// reserve takes one socket of the budget.
func (p *socketPool) reserve() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.all) >= p.limit {
		return false
	}
	p.all = append(p.all, nil) // placeholder, replaced or removed by commit
	return true
}

func (p *socketPool) unreserve() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, v := range slices.Backward(p.all) {
		if v == nil {
			p.all = append(p.all[:i], p.all[i+1:]...)
			return
		}
	}
}

func (p *socketPool) commit(s *udpSock) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, x := range p.all {
		if x == nil {
			p.all[i] = s
			break
		}
	}
	p.byLocal[s.local] = s
}

// connOwner is the session group's handle on a socket: a pointer, so the
// group tells sockets apart by identity even when the Network's conn type
// cannot be compared.
type connOwner struct{ conn net.PacketConn }

// Close closes the socket.
func (o *connOwner) Close() error { return o.conn.Close() }

// open binds one socket, records its concrete local address and hop control,
// hands it to the session group and starts its read loop. A typed-nil conn
// from the Network is a failed bind.
func (p *socketPool) open(ctx context.Context, fam protocol.Family, laddr netip.AddrPort, purpose string, index uint8, rcvbuf int) (*udpSock, error) {
	return p.openWith(ctx, fam, purpose, index, rcvbuf, func() (net.PacketConn, error) { return p.listen(ctx, fam, laddr, purpose) })
}

// openPrimary binds the primary socket of family fam on addr: at the
// pinned port (Options.Sockets.LocalPort) when there is one, through the shared
// ports when the session has them.
func (p *socketPool) openPrimary(ctx context.Context, fam protocol.Family, addr netip.Addr) (*udpSock, error) {
	laddr := netip.AddrPortFrom(addr, p.pin.port)
	if p.pin.port == 0 {
		return p.open(ctx, fam, laddr, PurposeProbe, nat.IndexPrimary, primaryRecvBuffer)
	}
	return p.openWith(ctx, fam, PurposeProbe, nat.IndexPrimary, primaryRecvBuffer, func() (net.PacketConn, error) {
		conn, err := p.listenPinned(ctx, fam, laddr)
		if err != nil && udpsock.IsPortInUse(err) {
			err = fmt.Errorf("%w: %w", ErrLocalPortInUse, err)
		}
		return conn, err
	})
}

// listenPinned binds the pinned primary socket: a member of the shared
// socket when the session shares ports on a Network that allows it, else a
// socket of its own.
func (p *socketPool) listenPinned(ctx context.Context, fam protocol.Family, laddr netip.AddrPort) (net.PacketConn, error) {
	if p.pin.shared == nil || !shareable(p.netw) {
		return p.listen(ctx, fam, laddr, PurposeProbe)
	}
	if err := faultinject.Point(fiProbeBind); err != nil {
		return nil, err
	}
	c, err := p.pin.shared.join(ctx, Env{Net: p.netw, Clock: p.pin.clock}, famNetwork(fam), laddr, sharedDecoder(p.pin.codec), true)
	if err != nil {
		if _, ok := errors.AsType[*PanicError](err); ok {
			p.panics.Add(1)
		}
		return nil, err
	}
	return c, nil
}

// openWith opens a socket through listen; see open.
func (p *socketPool) openWith(ctx context.Context, fam protocol.Family, purpose string, index uint8, rcvbuf int, listen func() (net.PacketConn, error)) (*udpSock, error) {
	if !p.reserve() {
		return nil, errNoSockets
	}
	conn, err := listen()
	if err != nil {
		p.unreserve()
		return nil, err
	}
	name := purpose + ":" + string(fam) + ":" + strconv.Itoa(int(index))
	owner := &connOwner{conn: conn}
	if !p.g.Own(name, owner) {
		p.unreserve()
		return nil, net.ErrClosed
	}
	local := p.concreteLocal(ctx, fam, conn)
	if sb, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
		if pe := life.Safe("setreadbuffer", func() { _ = sb.SetReadBuffer(rcvbuf) }); pe != nil {
			p.panics.Add(1)
		}
	}
	s := &udpSock{
		conn: conn, owner: owner, fam: fam, id: nat.SocketID(fam, index), local: local,
		turn: make(chan struct{}, 1), readDone: make(chan struct{}), op: p.op,
		rate: newBucket(preRatePerSec, preRateBurst),
	}
	s.hop = newHopCtl(conn, p.panics)
	p.commit(s)
	cnt := p.cnt[fam.Index()]
	cnt.sockets.Add(1)
	if !p.g.Go("udp-read:"+name, func(context.Context) { s.readLoop(p.sink, cnt) }) {
		close(s.readDone)
	}
	return s, nil
}

// listen calls Network.ListenPacket in a recover boundary.
func (p *socketPool) listen(ctx context.Context, fam protocol.Family, laddr netip.AddrPort, purpose string) (net.PacketConn, error) {
	if err := faultinject.Point(fiProbeBind); err != nil {
		return nil, err
	}
	conn, err := listenPacket(ctx, p.netw, famNetwork(fam), laddr, purpose)
	if _, ok := errors.AsType[*PanicError](err); ok {
		p.panics.Add(1)
	}
	return conn, err
}

// listenPacket takes ownership of any socket the network returns, including
// a partial bind result. Only a successful, non-nil socket escapes.
func listenPacket(ctx context.Context, nw Network, family string, addr netip.AddrPort, purpose string) (net.PacketConn, error) {
	var conn net.PacketConn
	var err error
	pe := life.Safe("network.listenpacket", func() {
		conn, err = nw.ListenPacket(ctx, family, addr, purpose)
	})
	if pe != nil {
		return nil, pe
	}
	if err != nil {
		if !life.IsNil(conn) {
			var closeErr error
			pe := life.Safe("socket.close", func() { closeErr = conn.Close() })
			err = errors.Join(err, closeErr, pe)
		}
		return nil, err
	}
	if life.IsNil(conn) {
		return nil, errNilConn
	}
	return conn, nil
}

var errNilConn = errors.New("holepunch: Network.ListenPacket returned a nil conn")

// concreteLocal returns the socket's local address with a wildcard replaced
// by the family's outbound address (Result.LocalAddr is always concrete).
func (p *socketPool) concreteLocal(ctx context.Context, fam protocol.Family, conn net.PacketConn) netip.AddrPort {
	var la net.Addr
	if pe := life.Safe("localaddr", func() { la = conn.LocalAddr() }); pe != nil {
		p.panics.Add(1)
	}
	ap, _ := netaddr.FromNetAddr(la)
	if ap.Addr().IsValid() && !ap.Addr().IsUnspecified() {
		return ap
	}
	return netip.AddrPortFrom(p.outboundAddr(ctx, fam), ap.Port())
}

// setSoleAddr names the address that stands for a wildcard socket when the
// host has no default route: an on-link peer needs none, and with a single
// address there is nothing to guess.
func (p *socketPool) setSoleAddr(fam protocol.Family, a netip.Addr) {
	p.mu.Lock()
	p.sole[fam.Index()] = a
	p.mu.Unlock()
}

// outboundAddr asks the Network once per family for the outbound address.
// Without one it is the host's sole LAN address, if it has just one.
func (p *socketPool) outboundAddr(ctx context.Context, fam protocol.Family) netip.Addr {
	i := fam.Index()
	p.mu.Lock()
	a, sole := p.outbound[i], p.sole[i]
	p.mu.Unlock()
	if a.IsValid() {
		return a
	}
	var err error
	if pe := life.Safe("network.outboundaddr", func() { a, err = p.netw.OutboundAddr(ctx, famNetwork(fam)) }); pe != nil || err != nil {
		if pe != nil {
			p.panics.Add(1)
		}
		return sole
	}
	a = a.Unmap().WithZone("")
	p.mu.Lock()
	p.outbound[i] = a
	p.mu.Unlock()
	return a
}

// byID returns the socket of family fam with the header id sock.
func (p *socketPool) byID(fam protocol.Family, sock uint8) *udpSock {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.all {
		if s != nil && s.fam == fam && s.id == sock {
			return s
		}
	}
	return nil
}

// ownsPort reports whether a socket of family fam is bound to port.
func (p *socketPool) ownsPort(fam protocol.Family, port uint16) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.all {
		if s != nil && s.fam == fam && s.local.Port() == port {
			return true
		}
	}
	return false
}

// byAddr returns the socket bound to local.
func (p *socketPool) byAddr(local netip.AddrPort) *udpSock {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.byLocal[local]
}

// roundSockets returns the n sockets a round of family fam initiates from: the
// primary first, then extra sockets, binding the missing ones on the primary's
// IP (a random port in [20000, 60000) first, then any). Sockets it could not
// obtain are reported in bindFailed and the round runs with fewer; three bind
// failures in a row stop the attempt.
func (p *socketPool) roundSockets(ctx context.Context, primary *udpSock, n int, purpose string) (socks []*udpSock, bindFailed int) {
	socks = append(socks, primary)
	fi := primary.fam.Index()
	for fails := 0; len(socks) < n && fails < extraBindTries; {
		p.mu.Lock()
		var s *udpSock
		if k := len(socks) - 1; k < len(p.extras[fi]) {
			s = p.extras[fi][k]
		}
		p.mu.Unlock()
		if s == nil {
			idx, err := p.takeIndex(primary.fam)
			if err != nil {
				break
			}
			if s, err = p.openExtra(ctx, primary, idx, purpose); err != nil {
				if errors.Is(err, errNoSockets) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					break
				}
				fails++
				continue
			}
			p.mu.Lock()
			p.extras[fi] = append(p.extras[fi], s)
			p.mu.Unlock()
		}
		fails = 0
		socks = append(socks, s)
	}
	return socks, n - len(socks)
}

// openExtra binds an extra round socket with the index idx.
func (p *socketPool) openExtra(ctx context.Context, primary *udpSock, idx uint8, purpose string) (*udpSock, error) {
	ip := primary.local.Addr()
	for range extraBindTries {
		port := p.pace.portIn(extraPortLo, extraPortHi)
		s, err := p.open(ctx, primary.fam, netip.AddrPortFrom(ip, port), purpose, idx, extraRecvBuffer)
		if err == nil || errors.Is(err, errNoSockets) || errors.Is(err, net.ErrClosed) {
			return s, err
		}
	}
	return p.open(ctx, primary.fam, netip.AddrPortFrom(ip, 0), purpose, idx, extraRecvBuffer)
}

// freshSocket binds a fresh socket of one round on the primary's IP at
// port, with the next round-socket index. It holds a place in the
// socket budget until release.
func (p *socketPool) freshSocket(ctx context.Context, primary *udpSock, port uint16) (*udpSock, error) {
	idx, err := p.takeIndex(primary.fam)
	if err != nil {
		return nil, err
	}
	return p.open(ctx, primary.fam, netip.AddrPortFrom(primary.local.Addr(), port), PurposeFresh, idx, extraRecvBuffer)
}

// pacedSocket binds a paced socket of one round (FamilySide.OpenPerSec)
// like an extra round socket, with the next round-socket index, but
// for that round only: it is not kept for later rounds and holds a place in
// the socket budget until release.
func (p *socketPool) pacedSocket(ctx context.Context, primary *udpSock, purpose string) (*udpSock, error) {
	idx, err := p.takeIndex(primary.fam)
	if err != nil {
		return nil, err
	}
	return p.openExtra(ctx, primary, idx, purpose)
}

// fitRound budgets both families before opening more sockets. Every new
// bind consumes one free slot and one family index. Ordinary round sockets
// can reuse extras, while fresh and paced binds always need new slots.
func (p *socketPool) fitRound(rp *protocol.RoundPlan) (limits [2]protocol.SocketLimit) {
	p.mu.Lock()
	defer p.mu.Unlock()
	free := max(0, p.limit-len(p.all))
	for i := range rp.Sides {
		side := &rp.Sides[i]
		f := side.Family.Index()
		indexes := max(0, int(nat.IndexLastExtra)+1-int(p.nextIndex[f]))
		left := min(free, indexes)
		reuse := 1
		if side.OpenPerSec == 0 {
			reuse += len(p.extras[f])
		}
		want := int(side.Sockets)
		side.Sockets = uint16(min(want, reuse+left))
		need := max(want-reuse, 0) + side.FreshSockets()
		if need > indexes {
			limits[f] |= protocol.SocketLimitIndex
		}
		if need > free {
			limits[f] |= protocol.SocketLimitBudget
		}
		newBinds := max(int(side.Sockets)-reuse, 0)
		for j, stage := range side.Stages {
			if stage.Kind != protocol.StageFresh {
				continue
			}
			count := min(int(stage.Count), left-newBinds)
			newBinds += count
			if count == int(stage.Count) {
				break
			}
			if count == 0 {
				side.Stages = slices.Delete(side.Stages, j, j+1)
			} else {
				side.Stages[j].Count = uint16(count)
			}
			break
		}
		free -= newBinds
	}
	return limits
}

// takeIndex takes the next round-socket index of family fam; errNoSockets
// once the header's index space is spent.
func (p *socketPool) takeIndex(fam protocol.Family) (uint8, error) {
	fi := fam.Index()
	p.mu.Lock()
	defer p.mu.Unlock()
	idx := p.nextIndex[fi]
	if idx > nat.IndexLastExtra {
		return 0, errNoSockets
	}
	p.nextIndex[fi]++
	return idx, nil
}

// sandwichHelper binds a sandwich helper socket (index 4) for one family
// round, or for one refresh probe, on the primary's IP: a new internal
// endpoint, so that its probes map anew on any NAT. It holds a place in the
// socket budget until release; nil when the budget or the bind refuses it.
func (p *socketPool) sandwichHelper(ctx context.Context, primary *udpSock) *udpSock {
	s, err := p.open(ctx, primary.fam, netip.AddrPortFrom(primary.local.Addr(), 0), PurposeProbe, nat.IndexSandwich, extraRecvBuffer)
	if err != nil {
		return nil
	}
	return s
}

// release closes s before the session ends — a round's sandwich helper,
// fresh or paced socket, or a refresh socket — and gives its place in the
// socket budget back. Its read loop ends on the close. A socket the closing
// session group already took is left to it.
func (p *socketPool) release(s *udpSock) {
	p.mu.Lock()
	p.all = slices.DeleteFunc(p.all, func(x *udpSock) bool { return x == s })
	if p.byLocal[s.local] == s {
		delete(p.byLocal, s.local)
	}
	p.mu.Unlock()
	if !p.g.Disown(s.owner) {
		return
	}
	if pe := life.Safe("socket.close", func() { _ = s.conn.Close() }); pe != nil {
		p.panics.Add(1)
	}
}
