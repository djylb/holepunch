package quicpath

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
	"github.com/quic-go/quic-go"
)

const (
	maxDialAttempts         = 3
	dialRetryDelay          = 200 * time.Millisecond
	defaultTransportTimeout = 10 * time.Second
	defaultIdleTimeout      = 30 * time.Second
)

// ErrRole reports disagreement with the role assigned by the coordinator.
var ErrRole = msgframe.ErrRole

// ErrNoBackup means every confirmed route uses the excluded socket and remote.
var ErrNoBackup = errors.New("quicpath: no confirmed alternative")

var errUnexpectedPeer = errors.New("quicpath: not a confirmed peer address")

// TransportSet owns the UDP session and the QUIC transports on its confirmed
// sockets. Open may use any confirmed route repeatedly until Close.
type TransportSet struct {
	owner   *Endpoint
	sess    *holepunch.Session
	role    protocol.Role
	paths   []holepunch.Path
	routes  []protocol.PathInfo
	socks   []*socket
	tls     *tls.Config
	timeout time.Duration

	mu        sync.Mutex
	terminal  error
	ctx       context.Context
	cancel    context.CancelCauseFunc
	conns     map[*Direct]struct{}
	active    sync.WaitGroup
	closeOnce sync.Once
	private   bool
	closeErr  error
}

func newTransportSet(e *Endpoint, sess *holepunch.Session, opt PathOptions, private bool) (*TransportSet, error) {
	res := sess.Result()
	diag := sess.Diagnostics()
	if diag.Path == nil || len(diag.ExtraPaths) != len(res.ExtraPaths) {
		return nil, errors.Join(invalid("missing confirmed route"), sess.Close())
	}
	s := &TransportSet{owner: e, sess: sess, role: res.Role, paths: res.Paths(), private: private,
		routes: append([]protocol.PathInfo{*diag.Path}, diag.ExtraPaths...), timeout: res.TransportTimeout,
		conns: make(map[*Direct]struct{})}
	if s.timeout <= 0 {
		s.timeout = defaultTransportTimeout
	}
	s.ctx, s.cancel = context.WithCancelCause(e.ctx)
	for _, pc := range sess.PacketConns() {
		guarded, err := transportConn(pc)
		if err != nil {
			return nil, errors.Join(err, s.Close())
		}
		s.socks = append(s.socks, &socket{pc: guarded, changed: make(chan struct{})})
	}
	for i, p := range s.paths {
		if p.SocketIndex < 0 || p.SocketIndex >= len(s.socks) {
			return nil, errors.Join(invalid("route has no socket"), s.Close())
		}
		s.paths[i].RemoteAddr = unmap(p.RemoteAddr)
	}
	var err error
	s.tls, err = e.tlsConfig(res, opt, s.pinFailed)
	if err == nil {
		err = e.own(s)
	}
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

// pinFailed is called synchronously on the TLS handshake stack. Record the
// first failure before waking the openers. Closing the transport must run
// outside that stack, which quic-go itself joins during transport shutdown.
func (s *TransportSet) pinFailed(err error) {
	s.mu.Lock()
	first := s.terminal == nil && s.ctx.Err() == nil
	if first {
		s.terminal = err
	}
	s.mu.Unlock()
	if first {
		context.AfterFunc(s.ctx, func() { _ = s.Close() })
		s.cancel(err)
	}
}

// Routes returns the confirmed routes, primary first. Each index can be
// supplied to Open.
func (s *TransportSet) Routes() []protocol.PathInfo {
	if s == nil {
		return nil
	}
	return slices.Clone(s.routes)
}

// Open starts a pinned connection on one confirmed route.
func (s *TransportSet) Open(ctx context.Context, index int) (*Direct, error) {
	return s.open(ctx, func() ([]int, error) {
		if index < 0 || index >= len(s.paths) {
			return nil, invalid("route index out of range")
		}
		return []int{index}, nil
	})
}

// OpenAny dials in route order or accepts on any confirmed route.
func (s *TransportSet) OpenAny(ctx context.Context) (*Direct, error) {
	return s.open(ctx, func() ([]int, error) { return s.alternatives(nil), nil })
}

// OpenBackup opens a route with a different local socket or peer address.
// previous must have been obtained from this set.
func (s *TransportSet) OpenBackup(ctx context.Context, previous *Direct) (*Direct, error) {
	return s.open(ctx, func() ([]int, error) {
		if previous == nil || previous.set != s {
			return nil, invalid("previous connection belongs to a different set")
		}
		if s.role != protocol.RoleInitiator {
			return nil, ErrRole
		}
		return s.alternatives(previous), nil
	})
}

func (s *TransportSet) alternatives(previous *Direct) []int {
	var routes []int
	for i, p := range s.paths {
		if previous != nil {
			prev := s.paths[previous.index]
			if prev.SocketIndex == p.SocketIndex && prev.RemoteAddr == p.RemoteAddr {
				continue
			}
		}
		routes = append(routes, i)
	}
	return routes
}

type connectionResult struct {
	qc    *quic.Conn
	err   error
	index int
}

func (s *TransportSet) open(parent context.Context, selectRoutes func() ([]int, error)) (direct *Direct, err error) {
	if s == nil || s.owner == nil || life.IsNil(parent) {
		return nil, invalid("invalid transport set or context")
	}
	s.mu.Lock()
	if s.terminal != nil {
		err = s.terminal
		s.mu.Unlock()
		return nil, err
	}
	s.active.Add(1)
	s.mu.Unlock()
	defer func() {
		s.active.Done()
		s.mu.Lock()
		cause := s.terminal
		s.mu.Unlock()
		if err != nil && errors.Is(cause, ErrPin) {
			if cleanup := s.Close(); cleanup != nil {
				err = errors.Join(err, cleanup)
			}
		}
	}()
	indices, err := selectRoutes()
	if err != nil {
		return nil, err
	}
	if len(indices) == 0 {
		return nil, ErrNoBackup
	}
	if pe := life.Safe("quic.open", func() { direct, err = s.openRoutes(parent, indices) }); pe != nil {
		return nil, pe
	}
	return direct, err
}

func (s *TransportSet) openRoutes(parent context.Context, indices []int) (_ *Direct, err error) {
	ctx, cancel := context.WithCancelCause(parent)
	stop := context.AfterFunc(s.ctx, func() { cancel(context.Cause(s.ctx)) })
	defer func() { stop(); cancel(context.Canceled) }()
	if err := context.Cause(s.ctx); err != nil {
		return nil, err
	}
	ctx, end := timeshim.WithTimeout(ctx, s.owner.pathClock(), s.timeout)
	defer end()
	if err := life.Cause(parent); err != nil {
		return nil, err
	}
	var r connectionResult
	if s.role == protocol.RoleInitiator {
		r = s.dial(ctx, indices)
	} else {
		r = s.accept(ctx, indices)
	}
	if qc := r.qc; qc != nil {
		// The opener owns the connection until it is registered with the set.
		defer func() {
			if r.qc != nil {
				err = errors.Join(err, closeResource(func() error { return qc.CloseWithError(codeClosed, "closed") }))
			}
		}()
	}
	if r.err == nil && s.private && s.role == protocol.RoleResponder {
		for _, sock := range s.socks {
			if sock.ln != nil {
				r.err = errors.Join(r.err, closeResource(sock.ln.Close))
				sock.ln = nil // this set delivers just one connection
			}
		}
	}
	err = life.Cause(parent)
	if err == nil {
		err = life.Cause(ctx)
	}
	if err == nil {
		err = r.err
	}
	var direct *Direct
	if err == nil {
		// The connection is closed by the deferred cleanup until the set owns it.
		//goland:noinspection GoResourceLeak
		direct = newDirect(s, r.qc, r.index)
	}
	s.mu.Lock()
	if s.terminal != nil {
		err = s.terminal
	} else if direct != nil {
		s.conns[direct] = struct{}{}
		r.qc = nil
		s.mu.Unlock()
		direct.watch()
		return direct, nil
	}
	s.mu.Unlock()
	return nil, err
}

// dial shares the remaining handshake budget over the untried paths.
// Only a remote QUIC refusal can justify another attempt on the same path.
func (s *TransportSet) dial(ctx context.Context, indices []int) connectionResult {
	clock := s.owner.pathClock()
	deadline, _ := ctx.Deadline()
	r := connectionResult{err: ErrNoBackup}
	for pos, i := range indices {
		path := s.paths[i]
		sock := s.socks[path.SocketIndex]
		sock.mu.Lock()
		if sock.tr == nil {
			sock.tr = &quic.Transport{Conn: sock.pc}
		}
		tr := sock.tr
		sock.mu.Unlock()
		budget := timeshim.Until(clock, deadline) / time.Duration(len(indices)-pos)
		candidate, cancel := timeshim.WithTimeout(ctx, clock, budget)
		conf := pathConfig(s.owner.cfg.QUIC, path, s.timeout)
		remote := net.UDPAddrFromAddrPort(path.RemoteAddr)
		for attempt := 1; ; attempt++ {
			r.qc, r.err = tr.Dial(candidate, remote, s.tls, conf)
			if r.err == nil || final(r.err) || attempt >= maxDialAttempts || timeshim.Sleep(candidate, clock, dialRetryDelay) != nil {
				break
			}
		}
		cancel()
		r.index = i
		if r.err == nil {
			return r
		}
		var te *quic.TransportError
		if ctx.Err() != nil || errors.Is(r.err, ErrPin) || errors.As(r.err, &te) && te.ErrorCode.IsCryptoError() {
			break
		}
	}
	r.err = classify(r.err)
	return r
}

func (s *TransportSet) accept(ctx context.Context, indices []int) connectionResult {
	if len(indices) == 1 {
		return s.acceptOne(ctx, indices[0])
	}
	workers := life.New(ctx)
	results := make(chan connectionResult, len(indices))
	for _, i := range indices {
		if !workers.Go("quic.accept", func(ctx context.Context) {
			var r connectionResult
			if pe := life.Safe("quic.accept", func() { r = s.acceptOne(ctx, i) }); pe != nil {
				r.err = pe
			}
			results <- r
		}) {
			results <- connectionResult{err: holepunch.ErrClosed}
		}
	}
	var first connectionResult
	for range indices {
		r := <-results
		switch {
		case first.qc == nil:
			first = r
			if r.qc != nil {
				workers.Fail(context.Canceled)
			}
		case r.qc != nil:
			_ = r.qc.CloseWithError(codeClosed, "closed")
		}
	}
	_ = workers.Close(life.JoinTimeout)
	return first
}

func (s *TransportSet) acceptOne(ctx context.Context, i int) connectionResult {
	p := s.paths[i]
	sock := s.socks[p.SocketIndex]
	ln, err := s.listener(ctx, sock, p)
	if err != nil {
		return connectionResult{err: err, index: i}
	}
	qc, err := sock.accept(ctx, ln, p.RemoteAddr, func(a netip.AddrPort) bool { _, ok := s.pathFrom(sock, a); return ok })
	return connectionResult{qc: qc, err: err, index: i}
}

// listener publishes a single initialization result to concurrent openers.
// Failure closes its transport before another opener can try the socket.
func (s *TransportSet) listener(ctx context.Context, sock *socket, p holepunch.Path) (*quic.Listener, error) {
	sock.mu.Lock()
	if a := sock.opening; a != nil {
		sock.mu.Unlock()
		select {
		case <-a.done:
			return a.ln, a.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	a := &listenAttempt{done: make(chan struct{})}
	sock.opening = a
	sock.mu.Unlock()
	tr := &quic.Transport{Conn: sock.pc}
	if pe := life.Safe("quic.listen", func() { a.ln, a.err = tr.Listen(s.tls, s.listenConfig(sock, p)) }); pe != nil {
		a.err = pe
	}
	if a.err != nil {
		a.err = errors.Join(a.err, closeResource(tr.Close))
	}
	sock.mu.Lock()
	if a.err == nil {
		sock.tr, sock.ln = tr, a.ln
	} else {
		sock.opening = nil
	}
	close(a.done)
	sock.mu.Unlock()
	return a.ln, a.err
}

func (s *TransportSet) listenConfig(sock *socket, first holepunch.Path) *quic.Config {
	conf := pathConfig(s.owner.cfg.QUIC, first, s.timeout)
	conf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		a, ok := addrPort(info.RemoteAddr)
		if !ok {
			return nil, errUnexpectedPeer
		}
		p, ok := s.pathFrom(sock, a)
		if !ok {
			return nil, errUnexpectedPeer
		}
		return pathConfig(s.owner.cfg.QUIC, p, s.timeout), nil
	}
	return conf
}

func (s *TransportSet) pathFrom(sock *socket, a netip.AddrPort) (holepunch.Path, bool) {
	for _, p := range s.paths {
		if s.socks[p.SocketIndex] == sock && p.RemoteAddr == a {
			return p, true
		}
	}
	return holepunch.Path{}, false
}

// Close stops admission, cancels and joins outstanding opens, and closes the
// QUIC connections and transports before releasing the session's UDP sockets.
func (s *TransportSet) Close() error {
	if s == nil || s.owner == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		if s.terminal == nil {
			s.terminal = holepunch.ErrClosed
		}
		cause := s.terminal
		s.mu.Unlock()
		s.cancel(cause)
		s.active.Wait()
		s.mu.Lock()
		conns := s.conns
		s.conns = nil
		s.mu.Unlock()
		for d := range conns {
			err := d.closeConn()
			s.closeErr = errors.Join(s.closeErr, err)
			if !s.private {
				d.complete(err)
			}
		}
		for _, sock := range s.socks {
			s.closeErr = errors.Join(s.closeErr, sock.close())
		}
		s.closeErr = errors.Join(s.closeErr, closeResource(s.sess.Close))
		if s.private {
			for d := range conns {
				d.complete(s.closeErr)
			}
		}
		s.owner.forget(s)
	})
	return s.closeErr
}

func (s *TransportSet) untrack(d *Direct) {
	s.mu.Lock()
	delete(s.conns, d)
	s.mu.Unlock()
}
