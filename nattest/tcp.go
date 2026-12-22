package nattest

import (
	"context"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/djylb/holepunch/internal/deadline"
	"github.com/djylb/timeshim"
)

const (
	tcpBacklog    = 128
	tcpSegment    = 1200    // payload bytes of one segment
	tcpBuffer     = 1 << 20 // unread bytes; the segment beyond stalls the connection
	tcpSynRetry   = time.Second
	tcpSynRetries = 6
)

type segmentKind uint8

const (
	segSyn segmentKind = iota
	segSynAck
	segAck // completes the handshake
	segData
	segFin
	segRst
)

// segment is what makes a packet a TCP segment. seq numbers the data and FIN
// segments of one direction, starting at zero.
type segment struct {
	seq  uint64
	kind segmentKind
}

type tcpFlow struct{ local, remote netip.AddrPort }

// tcpHost is the TCP state of a Host. Its lock is a leaf: nothing is sent
// while it is held, because a segment on a path without delay is delivered,
// and answered, before send returns.
type tcpHost struct {
	mu        sync.Mutex
	endpoints map[netip.AddrPort]*TCPEndpoint
	conns     map[tcpFlow]*TCPConn
}

// open counts the endpoints and the connections somebody owns: not those
// whose handshake was never completed.
func (t *tcpHost) open() int {
	t.mu.Lock()
	n := len(t.endpoints)
	conns := slices.Collect(maps.Values(t.conns))
	t.mu.Unlock()
	for _, c := range conns {
		c.mu.Lock()
		if c.open || c.from == nil {
			n++
		}
		c.mu.Unlock()
	}
	return n
}

func (t *tcpHost) crash() {
	t.mu.Lock()
	eps := slices.Collect(maps.Values(t.endpoints))
	conns := slices.Collect(maps.Values(t.conns))
	t.mu.Unlock()
	for _, e := range eps {
		_ = e.Close()
	}
	for _, c := range conns {
		_ = c.SetLinger(0)
		_ = c.Close()
	}
}

// TCPEndpoint is a TCP port of a Host that listens and dials at the same
// time: the simulated counterpart of tcpsock.Endpoint, with its methods.
type TCPEndpoint struct {
	h       *Host
	local   netip.AddrPort
	backlog chan *TCPConn
	closing chan struct{}
	once    sync.Once
}

var _ net.Listener = (*TCPEndpoint)(nil)

// ListenTCP opens a TCP port on one of the host's addresses, or on a loopback
// address. Port 0 picks a seeded ephemeral port. The caller closes the
// endpoint.
func (h *Host) ListenTCP(ctx context.Context, local netip.AddrPort) (*TCPEndpoint, error) {
	ip := local.Addr().Unmap()
	fail := func(err error) (*TCPEndpoint, error) {
		return nil, &net.OpError{Op: "listen", Net: "tcp", Addr: net.TCPAddrFromAddrPort(local), Err: err}
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if h.isClosed() {
		return fail(net.ErrClosed)
	}
	if !h.owns(ip) && !ip.IsLoopback() {
		return fail(syscall.EADDRNOTAVAIL)
	}
	port := local.Port()
	h.mu.Lock() // guards rng
	draw := func() uint16 { return uint16(ephemeralLo + h.rng.IntN(ephemeralHi-ephemeralLo+1)) }
	t := &h.tcp
	t.mu.Lock()
	defer h.mu.Unlock()
	defer t.mu.Unlock()
	free := func(p uint16) bool { return t.endpoints[netip.AddrPortFrom(ip, p)] == nil }
	if port == 0 {
		port = draw()
		for range ephemeralHi - ephemeralLo {
			if free(port) {
				break
			}
			port++
			if port > ephemeralHi {
				port = ephemeralLo
			}
		}
	}
	if !free(port) {
		return fail(syscall.EADDRINUSE)
	}
	e := &TCPEndpoint{
		h: h, local: netip.AddrPortFrom(ip, port),
		backlog: make(chan *TCPConn, tcpBacklog), closing: make(chan struct{}),
	}
	if t.endpoints == nil {
		t.endpoints = make(map[netip.AddrPort]*TCPEndpoint)
		t.conns = make(map[tcpFlow]*TCPConn)
	}
	t.endpoints[e.local] = e
	return e, nil
}

// LocalAddr returns the bound address, also after Close.
func (e *TCPEndpoint) LocalAddr() netip.AddrPort { return e.local }

// Addr returns the bound address as a *net.TCPAddr.
func (e *TCPEndpoint) Addr() net.Addr { return net.TCPAddrFromAddrPort(e.local) }

// Accept waits for an incoming connection. The caller owns it.
func (e *TCPEndpoint) Accept() (net.Conn, error) {
	if !deadline.ChannelClosed(e.closing) {
		select {
		case c := <-e.backlog:
			return c, nil
		case <-e.closing:
		}
	}
	return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: e.Addr(), Err: net.ErrClosed}
}

// DialContext connects to remote from the bound port. The caller owns the
// connection.
func (e *TCPEndpoint) DialContext(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c := e.h.newTCPConn(tcpFlow{e.local, remote}, nil)
	fail := func(err error) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Source: e.Addr(), Addr: net.TCPAddrFromAddrPort(remote), Err: err}
	}
	if deadline.ChannelClosed(e.closing) || e.h.isClosed() {
		return fail(net.ErrClosed)
	}
	if remote.Port() == 0 || remote.Addr().Is4() != e.local.Addr().Is4() || remote == e.local {
		return fail(syscall.EADDRNOTAVAIL)
	}
	if !e.h.tcp.register(c) {
		return fail(syscall.EADDRINUSE)
	}
	wait := tcpSynRetry
	retry := timeshim.NewTimer(e.h.n.clock, wait)
	defer retry.Stop()
	err := error(syscall.ETIMEDOUT)
	for range tcpSynRetries {
		e.h.sendTCP(c.flow, segment{kind: segSyn}, nil)
		select {
		case <-c.established:
			return c, nil
		case <-c.dead:
			err = syscall.ECONNREFUSED
		case <-e.closing:
			err = net.ErrClosed
		case <-ctx.Done():
			err = ctx.Err()
		case <-retry.C:
			wait *= 2
			retry.Reset(wait)
			continue
		}
		break
	}
	_ = c.SetLinger(0)
	_ = c.Close()
	return fail(err)
}

// Close interrupts Accept and pending dials, resets the connections nobody
// accepted and leaves the others open.
func (e *TCPEndpoint) Close() error {
	err := net.ErrClosed
	e.once.Do(func() {
		err = nil
		t := &e.h.tcp
		t.mu.Lock()
		delete(t.endpoints, e.local)
		close(e.closing) // under the lock: no connection is queued afterwards
		t.mu.Unlock()
		for {
			select {
			case c := <-e.backlog:
				_ = c.SetLinger(0)
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}

// TCPConn is one end of a simulated TCP connection. It follows its deadlines
// on the network's clock. A write never blocks.
type TCPConn struct {
	h           *Host
	from        *TCPEndpoint // of an incoming connection until it is queued
	flow        tcpFlow
	established chan struct{} // the handshake is complete
	dead        chan struct{} // reset by the peer
	closing     chan struct{} // closed by Close
	arrived     chan struct{} // holds a token when there may be something to read
	rd, wd      deadline.Signal

	writing sync.Mutex // keeps the segments of one write in order
	mu      sync.Mutex // guards the fields below; a leaf
	buf     []byte
	sent    uint64
	got     uint64
	open    bool
	eof     bool
	reset   bool
	closed  bool
	linger  bool // Close sends FIN; SetLinger(0) clears it
}

var _ net.Conn = (*TCPConn)(nil)

func (h *Host) newTCPConn(flow tcpFlow, from *TCPEndpoint) *TCPConn {
	return &TCPConn{
		h: h, flow: flow, from: from, linger: true,
		established: make(chan struct{}), dead: make(chan struct{}), closing: make(chan struct{}),
		arrived: make(chan struct{}, 1), rd: deadline.New(), wd: deadline.New(),
	}
}

func (t *tcpHost) register(c *TCPConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns[c.flow] != nil {
		return false
	}
	t.conns[c.flow] = c
	return true
}

func (t *tcpHost) unregister(c *TCPConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns[c.flow] == c {
		delete(t.conns, c.flow)
	}
}

// sendTCP sends one segment along flow.
func (h *Host) sendTCP(flow tcpFlow, s segment, data []byte) {
	n := h.n
	if n.closed.Load() {
		return
	}
	p := newPacket(data)
	p.src, p.dst, p.ttl, p.tcp = flow.local, flow.remote, defaultHopLimit, &s
	n.log.add(n, evSend, h.name, p, dropNone)
	switch ip := p.dst.Addr(); {
	case ip.IsLoopback() || h.owns(ip):
		p.act, p.host = actDeliver, h
	case h.realm == n.core:
		p.act = actEnterCore
	default:
		p.act, p.realm = actRoute, h.realm
	}
	n.process(p)
}

// deliverTCP hands a segment to its connection or listener. A segment for
// neither is answered with a reset, as a real host does.
func (h *Host) deliverTCP(p *packet) {
	n := h.n
	n.log.add(n, evDeliver, h.name, p, dropNone)
	flow, s := tcpFlow{p.dst, p.src}, *p.tcp
	t := &h.tcp
	t.mu.Lock()
	c := t.conns[flow]
	if c == nil && s.kind == segSyn {
		if e := t.endpoints[p.dst]; e != nil {
			c = h.newTCPConn(flow, e)
			t.conns[flow] = c
		}
	}
	t.mu.Unlock()
	if c == nil {
		p.release()
		if s.kind != segRst {
			h.sendTCP(flow, segment{kind: segRst}, nil)
		}
		return
	}
	reply, answer := c.receive(s, p.data)
	p.release()
	if answer {
		h.sendTCP(flow, reply, nil)
	}
}

// receive takes one segment and returns the segment to answer with, if any.
func (c *TCPConn) receive(s segment, data []byte) (reply segment, answer bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch s.kind {
	case segSyn:
		// Answered again when the answer or the peer's ACK was lost.
		return segment{kind: segSynAck}, c.from != nil
	case segSynAck:
		if c.from != nil {
			return reply, false
		}
		c.openLocked()
		return segment{kind: segAck}, true
	case segAck:
		c.acceptLocked()
	case segRst:
		if !c.reset {
			c.reset = true
			close(c.dead)
		}
	case segData, segFin:
		c.acceptLocked() // data also proves that the handshake is complete
		if s.seq != c.got || c.eof || len(c.buf)+len(data) > tcpBuffer {
			return reply, false // a gap: nothing repeats the lost segment
		}
		c.got++
		c.buf = append(c.buf, data...)
		c.eof = s.kind == segFin
		c.wakeLocked()
	}
	return reply, false
}

func (c *TCPConn) openLocked() {
	if !c.open {
		c.open = true
		close(c.established)
	}
}

// acceptLocked queues an incoming connection on its endpoint once the
// handshake is complete. With a full backlog, or a closed endpoint, the
// connection is reset.
func (c *TCPConn) acceptLocked() {
	if c.from == nil || c.open {
		return
	}
	c.openLocked()
	t := &c.h.tcp
	t.mu.Lock()
	defer t.mu.Unlock()
	if !deadline.ChannelClosed(c.from.closing) {
		select {
		case c.from.backlog <- c:
			return
		default:
		}
	}
	delete(t.conns, c.flow) // the next segment is answered with a reset
}

func (c *TCPConn) wakeLocked() {
	select {
	case c.arrived <- struct{}{}:
	default:
	}
}

func (c *TCPConn) opErr(op string, err error) error {
	return &net.OpError{Op: op, Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
}

// Read implements net.Conn.
func (c *TCPConn) Read(b []byte) (int, error) {
	for {
		rd := c.rd.Wait()
		c.mu.Lock()
		switch {
		case c.closed:
			c.mu.Unlock()
			return 0, c.opErr("read", net.ErrClosed)
		case deadline.ChannelClosed(rd):
			c.mu.Unlock()
			return 0, c.opErr("read", os.ErrDeadlineExceeded)
		case c.reset:
			c.mu.Unlock()
			return 0, c.opErr("read", syscall.ECONNRESET)
		case len(c.buf) > 0 || len(b) == 0:
			n := copy(b, c.buf)
			c.buf = c.buf[n:]
			if len(c.buf) > 0 || c.eof {
				c.wakeLocked() // for another reader
			}
			c.mu.Unlock()
			return n, nil
		case c.eof:
			c.wakeLocked()
			c.mu.Unlock()
			return 0, io.EOF
		}
		c.mu.Unlock()
		select {
		case <-c.arrived:
		case <-c.dead:
		case <-c.closing:
		case <-rd:
		}
	}
}

// Write implements net.Conn. It never blocks and does not know whether the
// peer received the data.
func (c *TCPConn) Write(b []byte) (int, error) {
	c.writing.Lock()
	defer c.writing.Unlock()
	written := 0
	for {
		chunk := b[written:min(len(b), written+tcpSegment)]
		c.mu.Lock()
		var err error
		switch {
		case c.closed:
			err = net.ErrClosed
		case c.wd.Expired():
			err = os.ErrDeadlineExceeded
		case c.reset:
			err = syscall.ECONNRESET
		}
		seq := c.sent
		if err == nil && len(chunk) > 0 {
			c.sent++
		}
		c.mu.Unlock()
		if err != nil {
			return written, c.opErr("write", err)
		}
		if len(chunk) == 0 {
			return written, nil
		}
		c.h.sendTCP(c.flow, segment{kind: segData, seq: seq}, chunk)
		written += len(chunk)
	}
}

// SetLinger with zero makes Close reset the connection; other values restore
// the default, an orderly end.
func (c *TCPConn) SetLinger(sec int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.linger = sec != 0
	return nil
}

// Close ends the connection: the peer reads EOF after the data sent so far.
func (c *TCPConn) Close() error {
	c.writing.Lock()
	defer c.writing.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return c.opErr("close", net.ErrClosed)
	}
	c.closed = true
	last := segment{kind: segFin, seq: c.sent}
	if !c.linger || !c.open {
		last = segment{kind: segRst}
	}
	silent := c.reset
	c.mu.Unlock()
	close(c.closing)
	err := stopDeadlines(&c.rd, &c.wd)
	c.h.tcp.unregister(c)
	if !silent {
		c.h.sendTCP(c.flow, last, nil)
	}
	return err
}

// LocalAddr implements net.Conn.
func (c *TCPConn) LocalAddr() net.Addr { return net.TCPAddrFromAddrPort(c.flow.local) }

// RemoteAddr implements net.Conn.
func (c *TCPConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.flow.remote) }

// SetDeadline implements net.Conn on the network's clock.
func (c *TCPConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// SetReadDeadline implements net.Conn on the network's clock.
func (c *TCPConn) SetReadDeadline(t time.Time) error { return c.h.n.setDeadline(&c.rd, t) }

// SetWriteDeadline implements net.Conn on the network's clock. Writes never
// block, so only an expired deadline has an effect.
func (c *TCPConn) SetWriteDeadline(t time.Time) error { return c.h.n.setDeadline(&c.wd, t) }
