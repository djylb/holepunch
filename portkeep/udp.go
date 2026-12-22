package portkeep

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/deadline"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/stun"
	"github.com/djylb/holepunch/udpsock"
	"github.com/djylb/timeshim"
)

const (
	udpInterval  = 20 * time.Second
	udpQueue     = 256
	udpErrors    = 100 // read errors in a row before the socket counts as broken
	maxDatagram  = 64 << 10
	stunFirstRTO = 500 * time.Millisecond
	stunMemory   = time.Minute // for answers that come late or twice
)

// UDP is a kept UDP port. It is a net.PacketConn for everything but the
// answers of the observers and the probes of the checkers. An address it
// writes to is no stranger any more: a [Checker] there then proves nothing.
type UDP struct {
	k       *keeper
	sock    atomic.Pointer[udpSocket] // the current one
	inbox   chan datagram
	rd, wd  deadline.Signal
	buffers sync.Pool
}

type datagram struct {
	buf  *[]byte // pooled
	n    int
	from net.Addr
}

var _ net.PacketConn = (*UDP)(nil)

// ListenUDP opens a UDP port, sends from it to the observers and keeps doing
// so until Close. ctx bounds the opening only. It fails when the port cannot
// be opened; whatever fails later is in the State.
func ListenUDP(ctx context.Context, cfg Config) (*UDP, error) {
	cfg, err := withDefaults(cfg, udpInterval)
	if err != nil {
		return nil, err
	}
	u := &UDP{k: newKeeper(cfg, "udp"), inbox: make(chan datagram, udpQueue), rd: deadline.New(), wd: deadline.New()}
	u.buffers.New = func() any { return new(make([]byte, maxDatagram)) }
	u.k.open = func(ctx context.Context, local netip.AddrPort) (socket, error) {
		pc, err := cfg.listenUDP(ctx, local)
		if err != nil {
			return nil, err
		}
		s := &udpSocket{u: u, pc: pc, asked: make(map[stun.TransactionID]query)}
		u.sock.Store(s)
		return s, nil
	}
	if err := u.k.start(ctx); err != nil {
		return nil, err
	}
	return u, nil
}

func (cfg *Config) listenUDP(ctx context.Context, local netip.AddrPort) (pc net.PacketConn, err error) {
	perr := life.Safe("Network.ListenPacket", func() {
		pc, err = cfg.Network.ListenPacket(ctx, "udp"+suffix(local.Addr()), local, purpose)
	})
	if perr != nil {
		return nil, perr
	}
	if err != nil {
		return nil, err
	}
	if life.IsNil(pc) {
		return nil, errors.New("portkeep: ListenPacket returned no socket")
	}
	_ = udpsock.DisableICMPReports(pc) // without it reads fail now and then, which run survives
	return pc, nil
}

// State returns the current state and a channel that is closed when it
// changes. Call State again then.
func (u *UDP) State() (state State, changed <-chan struct{}) { return u.k.State() }

func (u *UDP) opError(op string, err error) error {
	return &net.OpError{Op: op, Net: "udp", Source: u.LocalAddr(), Err: err}
}

// ReadFrom returns the next datagram. Up to 256 wait to be read; more are
// dropped.
func (u *UDP) ReadFrom(b []byte) (int, net.Addr, error) {
	done, late := u.k.g.Context().Done(), u.rd.Wait()
	switch {
	case deadline.ChannelClosed(done):
		return 0, nil, u.opError("read", net.ErrClosed)
	case deadline.ChannelClosed(late):
		return 0, nil, u.opError("read", os.ErrDeadlineExceeded)
	}
	select {
	case d := <-u.inbox:
		n := copy(b, (*d.buf)[:d.n])
		u.buffers.Put(d.buf)
		return n, d.from, nil
	case <-done:
		return 0, nil, u.opError("read", net.ErrClosed)
	case <-late:
		return 0, nil, u.opError("read", os.ErrDeadlineExceeded)
	}
}

// WriteTo sends a datagram from the kept port. It fails while the port moves
// to another local address.
func (u *UDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	switch {
	case deadline.ChannelClosed(u.k.g.Context().Done()):
		return 0, u.opError("write", net.ErrClosed)
	case u.wd.Expired():
		return 0, u.opError("write", os.ErrDeadlineExceeded)
	}
	u.k.contacts.add(netaddr.Canon(netaddr.AddrPortOf(addr)).Addr())
	return u.sock.Load().pc.WriteTo(b, addr)
}

// LocalAddr returns the local address, a *net.UDPAddr.
func (u *UDP) LocalAddr() net.Addr {
	s, _ := u.k.State()
	return net.UDPAddrFromAddrPort(s.Local)
}

// SetDeadline implements net.PacketConn.
func (u *UDP) SetDeadline(t time.Time) error {
	return errors.Join(u.SetReadDeadline(t), u.SetWriteDeadline(t))
}

// SetReadDeadline implements net.PacketConn.
func (u *UDP) SetReadDeadline(t time.Time) error {
	u.rd.Set(timeshim.Real, t)
	return nil
}

// SetWriteDeadline implements net.PacketConn. Writes do not block, so only an
// expired deadline has an effect.
func (u *UDP) SetWriteDeadline(t time.Time) error {
	u.wd.Set(timeshim.Real, t)
	return nil
}

// Close gives the port up and removes the opening in the router. It waits
// for all of it, 5 s at most, and may be called more than once.
func (u *UDP) Close() error {
	err := u.k.stop()
	u.rd.Stop()
	u.wd.Stop()
	return err
}

// udpSocket is one bound UDP socket with its only reader.
type udpSocket struct {
	u  *UDP
	pc net.PacketConn

	mu    sync.Mutex // guards asked; a leaf
	asked map[stun.TransactionID]query
}

// query is an observer's answer being waited for, or no longer.
type query struct {
	server   netip.AddrPort
	answer   chan netip.AddrPort
	finished time.Time // zero while waiting
}

func (s *udpSocket) local() netip.AddrPort {
	return netaddr.Unmap(netaddr.AddrPortOf(s.pc.LocalAddr()))
}

func (s *udpSocket) close() { _ = life.Safe("PacketConn.Close", func() { _ = s.pc.Close() }) }

func (s *udpSocket) run(ctx context.Context) error {
	stop := life.OnDone(ctx, s.close)
	defer stop()
	var buf *[]byte
	for failed := 0; ; {
		if buf == nil {
			buf = s.u.buffers.Get().(*[]byte)
		}
		n, from, err := s.pc.ReadFrom(*buf)
		if err != nil {
			failed++
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || failed >= udpErrors {
				return err
			}
			continue
		}
		failed = 0
		if s.own((*buf)[:n], netaddr.Canon(netaddr.AddrPortOf(from))) {
			continue
		}
		select {
		case s.u.inbox <- datagram{buf: buf, n: n, from: from}:
			buf = nil
		default:
		}
	}
}

// own handles what is not for the user: answers of observers and probes.
func (s *udpSocket) own(b []byte, from netip.AddrPort) bool {
	if len(b) == probeLen {
		k := s.u.k
		k.mu.Lock()
		p, past := k.pending, k.past
		k.mu.Unlock()
		if past != nil && past.matches(b, from) {
			return true // a repetition
		}
		if p != nil && p.matches(b, from) {
			k.answered(p, from)
			_, _ = s.pc.WriteTo(appendProbe(nil, replyMagic, p.ours), netaddr.UDPAddr(from))
			return true
		}
	}
	if !stun.IsMessage(b) {
		return false
	}
	id, out, ok := stun.ParseBindingResponse(b)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q, ok := s.asked[id]
	if !ok || q.server != from {
		return false
	}
	select {
	case q.answer <- out:
	default:
	}
	return true
}

func (s *udpSocket) connect(_ context.Context, remote netip.AddrPort) (link, error) {
	return &udpLink{s: s, server: netaddr.Canon(remote), poked: make(chan struct{}, 1)}, nil
}

// udpLink is the flow to a STUN server.
type udpLink struct {
	s      *udpSocket
	server netip.AddrPort
	poked  chan struct{}
}

func (l *udpLink) ask(ctx context.Context) (netip.AddrPort, error) {
	id, q := stun.NewTransactionID(), query{server: l.server, answer: make(chan netip.AddrPort, 1)}
	l.s.mu.Lock()
	maps.DeleteFunc(l.s.asked, func(_ stun.TransactionID, q query) bool {
		return !q.finished.IsZero() && time.Since(q.finished) > stunMemory
	})
	l.s.asked[id] = q
	l.s.mu.Unlock()
	defer func() {
		l.s.mu.Lock()
		defer l.s.mu.Unlock()
		q.finished = time.Now()
		l.s.asked[id] = q
	}()
	req := stun.AppendBindingRequest(nil, id)
	rto := stunFirstRTO
	t := time.NewTimer(rto)
	defer t.Stop()
	for {
		if _, err := l.s.pc.WriteTo(req, netaddr.UDPAddr(l.server)); err != nil && !udpsock.IsICMPReport(err) {
			return netip.AddrPort{}, err
		}
		select {
		case out := <-q.answer:
			return out, nil
		case <-t.C:
			rto *= 2
			t.Reset(rto)
		case <-ctx.Done():
			return netip.AddrPort{}, errors.New("no answer")
		}
	}
}

func (l *udpLink) idle(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-l.poked:
	case <-ctx.Done():
	}
	return ctx.Err()
}

func (l *udpLink) poke() {
	select {
	case l.poked <- struct{}{}:
	default:
	}
}

func (*udpLink) close() {}
