package holepunch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/deadline"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/udpsock"
	"github.com/djylb/timeshim"
)

// ErrLocalPortUnavailable identifies a fixed-port or shared-tuple conflict.
var ErrLocalPortUnavailable = errors.New("holepunch: local port unavailable")

// ErrLocalPortInUse means that the operating system reported a port conflict.
var ErrLocalPortInUse = fmt.Errorf("%w: port in use", ErrLocalPortUnavailable)

// ErrLocalPathInUse means a live session owns the same shared local/remote tuple.
var ErrLocalPathInUse = fmt.Errorf("%w: path in use", ErrLocalPortUnavailable)

// Port-share limits.
const (
	shareQueue     = 256  // datagrams queued per member before the newest is dropped
	shareMaxWrites = 4096 // remotes a member remembers having written to
)

// SharedPorts lets concurrent sessions that pin the same Options.Sockets.LocalPort
// share one socket per family and local address instead of each binding the
// port. Every session that names the same SharedPorts and the same Network
// joins the socket the first one bound; the socket closes when the last
// session using it ends, or when the last Session it was handed over to
// closes. Use the same PortMapper for all members. The first eligible
// member starts one mapping for the physical socket. Each session may
// report it once, subject to its own policy. Retirement releases it.
// A failed attempt can be retried by a later session.
//
// The shared socket's single reader gives each datagram to one session: to
// the punching session whose key opens it, else to the session whose
// handed-over path runs to its source, else to the punching sessions that
// wrote to its source (a STUN
// server's answer, an upper-layer packet ahead of the handover). A
// session's packets carry nothing that names it on the wire. A Session
// handed over on a shared socket receives only the datagrams of its
// confirmed remotes; it owns a member of the socket, not the socket, so its
// PacketConn is the library's member conn rather than what
// Network.ListenPacket returned.
//
// Sharing needs a comparable Network value (SystemNetwork's is, and so is
// a pointer); with one that is not, every session binds the port itself and
// a second one at the same time fails with ErrLocalPortUnavailable. The
// member conn is no *net.UDPConn, and after the handover it does not
// follow the peer to a new address: a datagram from anywhere but the
// confirmed remotes does not reach it.
//
// The zero value is ready to use; a SharedPorts must not be copied after
// first use. It is safe for concurrent use.
type SharedPorts struct {
	stats sharedPortCounters
	mu    sync.Mutex
	ports map[shareKey]*portShare
}

// SharedPortStats counts classification and delivery work across a registry.
type SharedPortStats struct {
	Datagrams, ClassifierAttempts, Authenticated, QueueDrops uint64
	// ClassificationTime sums the time to identify authenticated datagrams.
	ClassificationTime time.Duration
	// AttemptHistogram counts datagrams with 0, 1, 2, 3–4 and 5+ trials.
	AttemptHistogram [5]uint64
	// ClassificationLimited counts datagrams whose search exhausted its tokens.
	ClassificationLimited uint64
	// AuthenticatedReads and DeliveryTime count and time classified datagrams
	// from the start of classification through the member read (queueing included).
	AuthenticatedReads uint64
	DeliveryTime       time.Duration
}

type sharedPortCounters struct {
	packets, attempts, authenticated, drops, elapsed atomic.Uint64
	limited, reads, delivery                         atomic.Uint64
	histogram                                        [5]atomic.Uint64
}

// Stats returns cumulative counters for every socket in sp.
func (sp *SharedPorts) Stats() SharedPortStats {
	s := &sp.stats
	st := SharedPortStats{
		Datagrams: s.packets.Load(), ClassifierAttempts: s.attempts.Load(),
		Authenticated: s.authenticated.Load(), QueueDrops: s.drops.Load(),
		ClassificationTime: time.Duration(s.elapsed.Load()), ClassificationLimited: s.limited.Load(),
		AuthenticatedReads: s.reads.Load(), DeliveryTime: time.Duration(s.delivery.Load()),
	}
	for i := range st.AttemptHistogram {
		st.AttemptHistogram[i] = s.histogram[i].Load()
	}
	return st
}

// shareKey names one shared socket. netw is the sessions' Network, which
// must be comparable for sharing (shareable).
type shareKey struct {
	netw    Network
	network string
	laddr   netip.AddrPort
}

// shareable reports whether sessions on netw can share sockets: its value
// compares with == without panicking.
func shareable(netw Network) bool { return reflect.ValueOf(netw).Comparable() }

// portShare owns one shared socket; its group runs the sole reader and its members are the sessions' views of it. It is in the registry
// from its creation until its conn is closed (retire), so a session never
// binds the port while the library still holds it.
type portShare struct {
	sp        *SharedPorts
	clock     timeshim.Clock // retained for the lifetime of this physical reader
	key       shareKey
	conn      net.PacketConn // set by bind on success, before bound closes
	local     net.Addr       // conn's local address, read once by bind
	g         *life.Group
	bound     chan struct{}                    // closed when bind is done
	gone      chan struct{}                    // closed by retire once the conn is closed and the share forgotten
	owners    map[netip.AddrPort]*sharedConn   // guarded by mu
	writers   map[netip.AddrPort][]*sharedConn // immutable per-source snapshots guarded by mu
	envelopes []*sharedConn                    // punching members accepting STUN-enclosed ciphertext
	punching  []*sharedConn                    // immutable snapshot guarded by mu

	turn   chan struct{} // the write turn across members: one hop change and write at a time
	hop    hopCtl
	curHop int // guarded by the turn
	panics atomic.Int64

	mu      sync.Mutex
	mapping *sharedMapping
	members []*sharedConn // replaced, never modified in place
	closing bool          // no member joins any more

	retired  atomic.Bool   // retire ran or runs: the first caller does it, others return at once
	readDone chan struct{} // closed when the reader returns
	dead     chan struct{} // closed when the reader stopped on an error: readErr is set
	readErr  error
	closeErr error // published by retire before gone closes

	// the reader's own
	cursor int // next member to try when a classification burst is exhausted

	classify bucket // classification trials, a pre-AEAD limit
}

// join returns a member of the shared socket on laddr, binding it through
// netw when no session holds it. accept is the member's classifier: whether
// a datagram is one of its session's. Sessions that join while the socket
// is being bound wait for that bind; when it fails they bind themselves, so
// each gets its own error. A socket being closed is waited for, then bound
// anew.
func (sp *SharedPorts) join(ctx context.Context, env Env, network string, laddr netip.AddrPort, accept packetDecoder, envelopes bool) (*sharedConn, error) {
	key := shareKey{netw: env.Net, network: network, laddr: laddr}
	for {
		if err := life.Cause(ctx); err != nil {
			return nil, err
		}
		sp.mu.Lock()
		sh := sp.ports[key]
		creator := sh == nil
		if creator {
			sh = &portShare{sp: sp, key: key, clock: timeshim.Or(env.Clock), bound: make(chan struct{}), gone: make(chan struct{})}
			if sp.ports == nil {
				sp.ports = map[shareKey]*portShare{}
			}
			sp.ports[key] = sh
		}
		sp.mu.Unlock()
		if creator {
			if err := sh.bind(ctx); err != nil {
				sp.forget(sh)
				close(sh.gone)
				return nil, err
			}
		} else if !waitFor(ctx, sh.bound) {
			return nil, context.Cause(ctx)
		}
		if sh.conn == nil { // the creator's bind failed: try ours
			continue
		}
		if c := sh.add(accept, envelopes); c != nil {
			return c, nil
		}
		// The socket is closing: wait until it is closed and bind it anew.
		if !waitFor(ctx, sh.gone) {
			return nil, context.Cause(ctx)
		}
	}
}

// waitFor waits for ch to close; false when ctx ends first.
func waitFor(ctx context.Context, ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return deadline.ChannelClosed(ch)
	}
}

// bind binds the socket and starts its reader; bound is closed either way,
// conn set only on success. It calls the Network outside every lock.
func (sh *portShare) bind(ctx context.Context) error {
	defer close(sh.bound)
	conn, err := listenPacket(ctx, sh.key.netw, sh.key.network, sh.key.laddr, PurposeProbe)
	if err != nil {
		return err
	}
	_ = life.Safe("localaddr", func() { sh.local = conn.LocalAddr() })
	if sb, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
		_ = life.Safe("setreadbuffer", func() { _ = sb.SetReadBuffer(primaryRecvBuffer) })
	}
	sh.g = life.New(context.Background())
	sh.owners = make(map[netip.AddrPort]*sharedConn)
	sh.turn = make(chan struct{}, 1)
	sh.readDone = make(chan struct{})
	sh.dead = make(chan struct{})
	sh.classify = newBucket(preRatePerSec, preRateBurst)
	sh.hop = newHopCtl(conn, &sh.panics)
	sh.conn = conn
	if !sh.g.Go("udp-read:shared", func(context.Context) { sh.readLoop() }) {
		close(sh.readDone)
	}
	return nil
}

// forget removes sh from the registry if it is still the socket of its key.
func (sp *SharedPorts) forget(sh *portShare) {
	sp.mu.Lock()
	if sp.ports[sh.key] == sh {
		delete(sp.ports, sh.key)
	}
	sp.mu.Unlock()
}

// add makes a new member; nil when the socket is closing.
func (sh *portShare) add(accept packetDecoder, envelopes bool) *sharedConn {
	c := &sharedConn{sh: sh, accept: accept, q: make(chan receivedDatagram, shareQueue),
		closed: make(chan struct{}), rd: deadline.New(), wdWait: deadline.New()}
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.closing {
		return nil
	}
	sh.members = append(slices.Clip(sh.members), c)
	sh.punching = append(slices.Clip(sh.punching), c)
	if envelopes {
		sh.envelopes = append(slices.Clip(sh.envelopes), c)
	}
	return c
}

// leavePunching removes c from future reader snapshots with mu held.
func (sh *portShare) leavePunching(c *sharedConn) {
	if i := slices.Index(sh.punching, c); i >= 0 {
		sh.punching = slices.Delete(slices.Clone(sh.punching), i, i+1)
	}
	if i := slices.Index(sh.envelopes, c); i >= 0 {
		sh.envelopes = slices.Delete(slices.Clone(sh.envelopes), i, i+1)
	}
	for ap := range c.wrote {
		sh.removeWriter(c, ap)
	}
	c.wrote = nil
}

// removeWriter drops a destination under sh.mu without changing a reader's snapshot.
func (sh *portShare) removeWriter(c *sharedConn, ap netip.AddrPort) {
	old := sh.writers[ap]
	if len(old) <= 1 {
		delete(sh.writers, ap)
		return
	}
	sh.writers[ap] = slices.DeleteFunc(slices.Clone(old), func(x *sharedConn) bool { return x == c })
}

// remove takes c out of the members; the last one retires the socket.
func (sh *portShare) remove(c *sharedConn) error {
	sh.mu.Lock()
	sh.members = slices.DeleteFunc(slices.Clone(sh.members), func(x *sharedConn) bool { return x == c })
	sh.leavePunching(c)
	for ap := range c.remotes() {
		delete(sh.owners, ap)
	}
	last := len(sh.members) == 0
	if last {
		sh.closing = true
	}
	sh.mu.Unlock()
	if last {
		sh.retire(false)
		_ = sh.g.Close(-1) // also joins a reader that retired the socket itself
		<-sh.gone
		return sh.closeErr
	}
	return nil
}

// retire takes the socket out of service once: no member joins any more,
// the retiring caller closes the conn, and only then forgets it, so the
// next session binds the port anew. A second call returns at once: the
// reader must never wait for a retire that joins it.
func (sh *portShare) retire(fromReader bool) {
	if !sh.retired.CompareAndSwap(false, true) {
		return
	}
	sh.mu.Lock()
	sh.closing = true
	m := sh.mapping
	sh.mu.Unlock()
	if m != nil {
		sh.g.Fail(net.ErrClosed)
		m.close()
	}
	// Only the retiring owner closes the physical socket. A reader
	// retirement cannot join itself. The last member joins it in remove.
	pe := life.Safe("socket.close", func() {
		if err := sh.conn.Close(); !errors.Is(err, net.ErrClosed) {
			sh.closeErr = err
		}
	})
	if pe != nil {
		sh.closeErr = pe
	}
	if !fromReader {
		_ = sh.g.Close(-1)
	}
	sh.sp.forget(sh)
	close(sh.gone)
}

// readLoop is the socket's only reader. It routes every datagram (route)
// and hands ICMP reports on (report); a read timeout nobody asked for is
// cleared, a datagram larger than the buffer dropped. Any other error ends
// it, every member's reads and the socket.
func (sh *portShare) readLoop() {
	defer close(sh.readDone)
	var err error
	if pe := life.Safe("shared.read", func() { err = sh.readDatagrams() }); pe != nil {
		err = pe
	}
	if !sh.retired.Load() {
		sh.mu.Lock()
		sh.closing = true
		sh.mu.Unlock()
		sh.readErr = err
		close(sh.dead)
		sh.retire(true)
	}
}

func (sh *portShare) readDatagrams() error {
	buf := make([]byte, netaddr.MaxUDPPayload)
	for {
		n, from, err := readDatagram(sh.conn, buf)
		if err != nil {
			var ne net.Error
			switch {
			case errors.As(err, &ne) && ne.Timeout() || errors.Is(err, os.ErrDeadlineExceeded):
				if resetErr := sh.conn.SetReadDeadline(time.Time{}); resetErr != nil {
					return resetErr
				}
				continue
			case udpsock.IsICMPReport(err):
				sh.report(err)
				continue
			case udpsock.IsTruncated(err):
				continue
			}
			return err
		}
		sh.route(buf[:n], from)
	}
}

// addrPortReader and addrPortWriter are *net.UDPConn's allocation-free
// read and write, which a conn may have.
type (
	addrPortReader interface {
		ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	}
	addrPortWriter interface {
		WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
	}
)

// route gives the datagram in b to its member or members:
//
//  1. among the members still punching, the only one when no member
//     claimed the source, else the one whose classifier accepts it (a
//     claimed source only when a punching member wrote to it) — the
//     session key opens it;
//  2. else the member that claimed the source at the handover;
//  3. else every member still punching that wrote to the source.
//
// Anything else is dropped. Only datagrams in holepunch's forms are
// classified (an upper-layer packet never is), within a pre-AEAD rate
// limit, so a claimed path costs its datagrams no decryption.
func (sh *portShare) route(pkt []byte, from netip.AddrPort) {
	sh.sp.stats.packets.Add(1)
	sh.mu.Lock()
	open, owner, writers := sh.punching, sh.owners[from], sh.writers[from]
	candidates := open
	if udpwire.Wrapped(pkt) {
		candidates = sh.envelopes
	}
	sh.mu.Unlock()
	var identified time.Time
	var opened *openedPacket
	trials := 0

	if len(candidates) > 0 && (owner == nil || len(writers) > 0) {
		if inner, d := peerPayload(pkt, true); d == udpwire.OK {
			start := sh.clock.Now()
			opened = &openedPacket{err: udpwire.ErrAuth}
			for range candidates {
				i := sh.cursor % len(candidates)
				c := candidates[i]
				if c.accept == nil {
					sh.cursor = (i + 1) % len(candidates)
					continue
				}
				if !sh.classify.take(start, 0) {
					sh.sp.stats.limited.Add(1)
					opened.err = udpwire.ErrRate
					break
				}
				trials++
				sh.cursor = (i + 1) % len(candidates)
				opened.err = c.accept(inner, opened)
				if opened.err == udpwire.OK || opened.err == udpwire.ErrPayload {
					identified = start
					sh.sp.stats.authenticated.Add(1)
					sh.sp.stats.elapsed.Add(uint64(max(sh.clock.Now().Sub(start), 0)))
					owner = c
					break
				}
			}
		}
	}
	sh.sp.stats.attempts.Add(uint64(trials))
	bin := min(trials, 4)
	if trials == 4 {
		bin = 3
	}
	sh.sp.stats.histogram[bin].Add(1)
	if owner == nil && opened != nil && opened.err == udpwire.ErrRate {
		return
	}
	if owner == nil && len(open) == 1 {
		owner = open[0]
	}
	if owner == nil && len(writers) == 0 {
		return
	}
	item := receivedDatagram{buf: bytes.Clone(pkt), from: from, identified: identified, opened: opened}
	if owner != nil {
		owner.deliver(item)
		return
	}
	for _, c := range writers {
		c.deliver(item)
	}
}

// report hands an ICMP report on when it can only concern one session: to
// the only member still punching. It names no address, so with several it
// is dropped rather than counted against sessions it does not concern; a
// Session's member never gets it.
func (sh *portShare) report(err error) {
	var to *sharedConn
	sh.mu.Lock()
	if len(sh.punching) == 1 {
		to = sh.punching[0]
	}
	sh.mu.Unlock()
	if to != nil {
		to.deliver(receivedDatagram{err: err})
	}
}

// acquire takes the write turn for c; it fails when c closes or its write
// deadline passes first.
func (sh *portShare) acquire(c *sharedConn) error {
	select {
	case sh.turn <- struct{}{}:
		if deadline.ChannelClosed(c.closed) {
			<-sh.turn
			return net.ErrClosed
		}
		if deadline.ChannelClosed(c.wdWait.Wait()) {
			<-sh.turn
			return os.ErrDeadlineExceeded
		}
		return nil
	case <-c.closed:
		return net.ErrClosed
	case <-c.wdWait.Wait():
		return os.ErrDeadlineExceeded
	}
}

// write writes out to `to` with c's hop limit, under the write turn.
func (sh *portShare) write(c *sharedConn, out []byte, to netip.AddrPort) (n int, err error) {
	if err := sh.acquire(c); err != nil {
		return 0, err
	}
	defer func() { <-sh.turn }()
	if hops := int(c.hops.Load()); hops != sh.curHop {
		switch err := sh.hop.set(hops); {
		case err == nil:
			sh.curHop = hops
		case hops == 0 || sh.curHop == 0:
			// A packet must not leave with a TTL it did not ask for; a
			// low-TTL one at another low TTL is still what it meant.
			return 0, err
		}
	}
	if err := c.beginWrite(); err != nil {
		return 0, err
	}
	defer c.endWrite()
	// A reply can reach the reader before the physical write returns.
	// Roll back a new registration on failure while still holding the turn.
	committed := false
	if c.noteWrote(to) {
		defer func() {
			if !committed {
				sh.mu.Lock()
				if _, ok := c.wrote[to]; ok {
					delete(c.wrote, to)
					sh.removeWriter(c, to)
				}
				sh.mu.Unlock()
			}
		}()
	}
	if w, ok := sh.conn.(addrPortWriter); ok {
		n, err = w.WriteToUDPAddrPort(out, to)
	} else {
		n, err = sh.conn.WriteTo(out, netaddr.UDPAddr(to))
	}
	if err == nil && n != len(out) {
		err = io.ErrShortWrite
	}
	committed = err == nil
	return n, err
}

// setHop applies hops at once, under the write turn, so that an unsupported
// TTL shows as the error of SetHopLimit.
func (sh *portShare) setHop(c *sharedConn, hops int) error {
	// Not a write: an expired write deadline of an earlier send must not
	// refuse the hop limit, or the session falls back to normal TTL.
	select {
	case sh.turn <- struct{}{}:
	case <-c.closed:
		return net.ErrClosed
	}
	defer func() { <-sh.turn }()
	if deadline.ChannelClosed(c.closed) {
		return net.ErrClosed
	}
	if err := sh.hop.set(hops); err != nil {
		return err
	}
	sh.curHop = hops
	c.hops.Store(int32(hops))
	return nil
}

// receivedDatagram is one queued datagram, or an error for the reader of a member.
type receivedDatagram struct {
	opened     *openedPacket
	identified time.Time
	buf        []byte
	err        error
	from       netip.AddrPort
}

// sharedConn is one session's member of a shared socket: a net.PacketConn
// whose reads are the datagrams the reader routed to it and whose writes go
// out on the shared socket with its own hop limit and write deadline.
type sharedConn struct {
	sh     *portShare
	accept packetDecoder // the session's classifier; read by the reader only
	q      chan receivedDatagram
	closed chan struct{}
	rd     deadline.Signal

	claims atomic.Pointer[map[netip.AddrPort]struct{}] // immutable snapshot for readers
	wrote  map[netip.AddrPort]struct{}                 // guarded by sh.mu

	deliveryMu sync.Mutex // orders queue delivery with close and drain
	closing    atomic.Bool
	hops       atomic.Int32

	wdMu        sync.Mutex
	wd          time.Time
	wdWait      deadline.Signal
	deadlineOps sync.WaitGroup // joined before releasing the physical write turn
	applying    bool           // guarded by wdMu; a physical deadline update is in flight
	writing     bool           // guarded by wdMu for the duration of the physical write
}

// deliver queues it, dropping it when the queue is full.
func (c *sharedConn) deliver(it receivedDatagram) {
	c.deliveryMu.Lock()
	defer c.deliveryMu.Unlock()
	if deadline.ChannelClosed(c.closed) {
		return
	}
	select {
	case c.q <- it:
	default:
		c.sh.sp.stats.drops.Add(1)
	}
}

func (c *sharedConn) remotes() map[netip.AddrPort]struct{} {
	if m := c.claims.Load(); m != nil {
		return *m
	}
	return nil
}

// claim makes c the only receiver of the datagrams from remotes, and of
// nothing else: the handover. It fails, claiming nothing, when another
// member holds one of them.
func (c *sharedConn) claim(remotes []netip.AddrPort) bool {
	m := make(map[netip.AddrPort]struct{}, len(remotes))
	for _, r := range remotes {
		m[netaddr.Canon(r)] = struct{}{}
	}
	sh := c.sh
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if deadline.ChannelClosed(c.closed) {
		return false
	}
	for r := range m {
		if owner := sh.owners[r]; owner != nil && owner != c {
			return false
		}
	}
	for r := range c.remotes() {
		delete(sh.owners, r)
	}
	for r := range m {
		sh.owners[r] = c
	}
	sh.leavePunching(c)
	c.claims.Store(&m)
	return true
}

// ReadFromUDPAddrPort reads the original ciphertext or application datagram.
// A punching runtime takes the immutable classification through receive.
func (c *sharedConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	d := c.receive()
	return copy(p, d.buf), d.from, d.err
}

func (c *sharedConn) receive() receivedDatagram {
	for {
		if deadline.ChannelClosed(c.closed) {
			return receivedDatagram{err: net.ErrClosed}
		}
		expires := c.rd.Wait()
		if deadline.ChannelClosed(expires) {
			return receivedDatagram{err: os.ErrDeadlineExceeded}
		}
		var d receivedDatagram
		var ok bool
		select {
		case d, ok = <-c.q:
		case <-c.closed:
			return receivedDatagram{err: net.ErrClosed}
		case <-expires:
			return receivedDatagram{err: os.ErrDeadlineExceeded}
		case <-c.sh.dead:
			select {
			case d, ok = <-c.q:
			default:
				return receivedDatagram{err: c.sh.readErr}
			}
		}
		if !ok {
			return receivedDatagram{err: net.ErrClosed}
		}
		// A routing decision may predate claim, even if delivery came later.
		if remotes := c.remotes(); remotes != nil {
			if _, ok := remotes[d.from]; !ok {
				continue
			}
		}
		if !d.identified.IsZero() {
			var latency time.Duration
			if pe := life.Safe("shared.clock", func() { latency = c.sh.clock.Now().Sub(d.identified) }); pe != nil {
				return receivedDatagram{err: pe}
			}
			c.sh.sp.stats.reads.Add(1)
			c.sh.sp.stats.delivery.Add(uint64(max(latency, 0)))
		}
		return d
	}
}

// ReadFrom implements net.PacketConn.
func (c *sharedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, from, err := c.ReadFromUDPAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, netaddr.UDPAddr(from), nil
}

// WriteToUDPAddrPort writes p to `to` on the shared socket.
func (c *sharedConn) WriteToUDPAddrPort(p []byte, to netip.AddrPort) (int, error) {
	if deadline.ChannelClosed(c.closed) {
		return 0, net.ErrClosed
	}
	to = netaddr.Canon(to)
	n, err := c.sh.write(c, p, to)
	if deadline.ChannelClosed(c.closed) && err != nil {
		return n, net.ErrClosed
	}
	return n, err
}

// WriteTo implements net.PacketConn.
func (c *sharedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	to, ok := netaddr.FromNetAddr(addr)
	if !ok {
		return 0, &net.OpError{Op: "write", Net: c.sh.key.network, Addr: addr, Err: errors.New("invalid address")}
	}
	return c.WriteToUDPAddrPort(p, to)
}

// noteWrote reports whether this write added a destination for route rule 3.
func (c *sharedConn) noteWrote(to netip.AddrPort) bool {
	if c.claims.Load() != nil {
		return false
	}
	sh := c.sh
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if deadline.ChannelClosed(c.closed) || c.claims.Load() != nil || len(c.wrote) >= shareMaxWrites {
		return false
	}
	if _, ok := c.wrote[to]; ok {
		return false
	}
	if c.wrote == nil {
		c.wrote = map[netip.AddrPort]struct{}{}
	}
	c.wrote[to] = struct{}{}
	if sh.writers == nil {
		sh.writers = make(map[netip.AddrPort][]*sharedConn)
	}
	sh.writers[to] = append(slices.Clip(sh.writers[to]), c)
	return true
}

// Close leaves the shared socket; the last member closes it.
func (c *sharedConn) Close() error {
	if !c.closing.CompareAndSwap(false, true) {
		return net.ErrClosed
	}
	close(c.closed)
	c.rd.Stop()
	c.wdMu.Lock()
	c.wdWait.Stop()
	c.wd = aLongTimeAgo
	deadlineErr := c.applyDeadlineLocked()
	closeErr := c.sh.remove(c)
	c.deliveryMu.Lock()
	close(c.q)
	for range c.q {
	}
	c.deliveryMu.Unlock()
	return errors.Join(deadlineErr, closeErr)
}

// LocalAddr returns the shared socket's local address.
func (c *sharedConn) LocalAddr() net.Addr { return c.sh.local }

// SetDeadline sets the read and write deadlines.
func (c *sharedConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

// SetReadDeadline sets c's own read deadline; a past one wakes a blocked
// read at once.
func (c *sharedConn) SetReadDeadline(t time.Time) error {
	if deadline.ChannelClosed(c.closed) || deadline.ChannelClosed(c.sh.dead) {
		return net.ErrClosed
	}
	c.rd.Set(timeshim.Real, t)
	return nil
}

// SetWriteDeadline sets c's own write deadline, applied to the shared
// socket for each of c's writes.
func (c *sharedConn) SetWriteDeadline(t time.Time) error {
	c.wdMu.Lock()
	if deadline.ChannelClosed(c.closed) {
		c.wdMu.Unlock()
		return net.ErrClosed
	}
	c.wd = t
	c.wdWait.Set(timeshim.Real, t)
	return c.applyDeadlineLocked()
}

// applyDeadlineLocked releases wdMu. One caller applies the latest deadline
// until it stays current across the external call. A reentrant setter only
// publishes its deadline. endWrite retains the physical turn until the last
// update completes, so an old owner cannot change the next owner's deadline.
func (c *sharedConn) applyDeadlineLocked() error {
	if !c.writing || c.applying {
		c.wdMu.Unlock()
		return nil
	}
	c.applying = true
	c.deadlineOps.Add(1)
	for {
		at := c.wd
		c.wdMu.Unlock()
		var err error
		if pe := life.Safe("shared.setwritedeadline", func() { err = c.sh.conn.SetWriteDeadline(at) }); pe != nil {
			err = pe
		}
		c.wdMu.Lock()
		if c.wd.Equal(at) {
			c.applying = false
			c.deadlineOps.Done()
			c.wdMu.Unlock()
			return err
		}
	}
}

func (c *sharedConn) beginWrite() error {
	c.wdMu.Lock()
	if deadline.ChannelClosed(c.closed) {
		c.wdMu.Unlock()
		return net.ErrClosed
	}
	c.writing = true
	if err := c.applyDeadlineLocked(); err != nil {
		c.endWrite()
		return err
	}
	if deadline.ChannelClosed(c.closed) {
		c.endWrite()
		return net.ErrClosed
	}
	return nil
}

func (c *sharedConn) endWrite() {
	c.wdMu.Lock()
	c.writing = false
	c.wdMu.Unlock()
	c.deadlineOps.Wait()
}

// SetHopLimit implements HopLimiter: c's writes leave with hops (0: the
// socket's default).
func (c *sharedConn) SetHopLimit(hops int) error {
	if deadline.ChannelClosed(c.closed) {
		return net.ErrClosed
	}
	return c.sh.setHop(c, hops)
}

// openedPacket carries the physical reader's classification through to the
// per-session role and replay checks, including failed opens of application
// data whose wire shape could be a handshake.
type openedPacket struct {
	h   udpwire.Header
	t   udpwire.TLVs
	err udpwire.DecodeError
}

type packetDecoder func([]byte, *openedPacket) udpwire.DecodeError

// sharedDecoder opens into private scratch, keeping ciphertext intact
// for other members and applications. Only the physical reader calls it.
func sharedDecoder(codec *udpwire.Codec) packetDecoder {
	if codec == nil {
		return nil
	}
	scratch := make([]byte, udpwire.MaxPlaintext)
	return func(pkt []byte, out *openedPacket) udpwire.DecodeError {
		return codec.Open(pkt, scratch, &out.h, &out.t)
	}
}
