package quicpath

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

const (
	// maxDialAttempts bounds a dial's QUIC handshake attempts within the
	// session's TransportTimeout. QUIC retransmits its own Initial packets;
	// another attempt only follows an explicit refusal.
	maxDialAttempts = 3
	// dialRetryDelay separates two attempts.
	dialRetryDelay = 200 * time.Millisecond
	// defaultTransportTimeout applies when the session carries none.
	defaultTransportTimeout = 10 * time.Second
	// defaultIdleTimeout applies when the path has no keepalive advice.
	defaultIdleTimeout = 30 * time.Second
)

// ErrRole is the error of a call this side's role does not make: the
// initiator dials, the responder accepts.
var ErrRole = errors.New("quicpath: not this role's side")

// errUnexpectedPeer refuses a connection attempt from an address that is
// not the peer's on a path of the socket.
var errUnexpectedPeer = errors.New("quicpath: not a confirmed peer address")

// ErrCleanupFailed means a QUIC resource failed to close. Discard the Session.
var ErrCleanupFailed = errors.New("quicpath: socket cleanup failed")

// CleanupPendingError means the operation ended while QUIC was returning the
// Session's sockets. The caller must obtain a nil Wait result before using the Session
// or its sockets again. A caller discarding the Session may close it at once.
// Unwrap preserves the failure and the context cancellation or deadline.
type CleanupPendingError struct {
	cause   error
	release *cleanupResult
}

func (e *CleanupPendingError) Error() string {
	return fmt.Sprintf("quicpath: session cleanup pending: %v", e.cause)
}
func (e *CleanupPendingError) Unwrap() error { return e.cause }

// Done closes when cleanup finishes. Wait returns its result.
func (e *CleanupPendingError) Done() <-chan struct{} { return e.release.done }

// Wait waits for cleanup. A nil result returns socket ownership to the caller.
// An error wraps ErrCleanupFailed and the Session has been discarded.
func (e *CleanupPendingError) Wait() error { <-e.release.done; return e.release.err }

type cleanupResult struct {
	done chan struct{}
	err  error
}

// Dial connects QUIC to the peer on the primary path, then tries confirmed
// alternatives within the session's TransportTimeout. This side must be
// the initiator (ErrRole). Only explicit refusals trigger another handshake
// on the same path (at most three attempts). A TLS failure ends the dial.
// On success the Conn owns sess: its Close closes the QUIC connection, the
// QUIC transport and the Session. An ordinary error returns ownership to the caller.
// For *CleanupPendingError, Wait reports when ownership returns. ErrCleanupFailed
// means cleanup discarded the session.
func Dial(ctx context.Context, sess *holepunch.Session, tlsConf *tls.Config, quicConf *quic.Config) (*Conn, error) {
	return connect(ctx, sess, tlsConf, quicConf, (*Endpoint).DialAny)
}

// Accept waits for the peer's QUIC connection on any confirmed
// path; this side must be the responder (ErrRole). It waits at most the
// session's TransportTimeout and takes connections from the path's
// confirmed peer addresses only. Once it has one it stops listening. On
// success and on failure, socket ownership follows the same rules as Dial.
func Accept(ctx context.Context, sess *holepunch.Session, tlsConf *tls.Config, quicConf *quic.Config) (*Conn, error) {
	return connect(ctx, sess, tlsConf, quicConf, (*Endpoint).AcceptAny)
}

// connect runs one pipe on a confirmed path of a private Endpoint, which
// the Conn then owns.
func connect(ctx context.Context, sess *holepunch.Session, tlsConf *tls.Config, quicConf *quic.Config,
	open func(*Endpoint, context.Context) (*Conn, error)) (*Conn, error) {
	e, err := NewEndpoint(sess, tlsConf, quicConf)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type outcome struct {
		c   *Conn
		err error
	}
	result := make(chan outcome)
	release := &cleanupResult{done: make(chan struct{})}
	e.workers.Go("quic.connect", func(context.Context) {
		var r outcome
		pe := life.Safe("quic.connect", func() {
			r.c, r.err = open(e, ctx)
			if r.err == nil {
				if e.role == protocol.RoleResponder {
					e.stopListening()
				}
				r.c.own = true
			}
		})
		if pe != nil {
			r.err = pe
		}
		select {
		case result <- r:
			if r.err == nil {
				return // the caller accepted ownership of the Conn
			}
		case <-ctx.Done():
		}
		defer close(release.done)
		release.err = e.shutdown(false)
	})
	select {
	case r := <-result:
		if r.err == nil {
			return r.c, nil
		}
		err = r.err
	case <-ctx.Done():
		err = ctx.Err()
	}
	select {
	case <-release.done:
		return nil, errors.Join(err, release.err)
	case <-ctx.Done():
		select {
		case <-release.done:
			return nil, errors.Join(err, release.err)
		default:
		}
		if !errors.Is(err, ctx.Err()) {
			err = errors.Join(err, ctx.Err())
		}
		return nil, &CleanupPendingError{cause: err, release: release}
	}
}

// Endpoint runs QUIC pipes on every confirmed path of a session, the extra
// paths (Result.ExtraPaths) included: the initiator dials a path, the
// responder accepts on it, and each pipe is a Conn. The Endpoint owns the
// session — Close closes every pipe, the QUIC transports and the Session.
// It runs one quic.Transport per socket, created at the first pipe on it:
// two paths of different kinds of network may share a socket
// (Session.PacketConns), and their pipes then share the transport, which
// tells them apart by the peer address.
//
// A path may carry a new pipe after its previous one died: the initiator
// dials it again and the responder accepts again. Until Close, a
// responder's transport keeps listening, and a connection the peer opened
// on another path of the same socket waits for the next Accept on that
// path (the newest one per path; an older one is closed).
//
//goland:noinspection GoStructLayout
type Endpoint struct {
	sess    *holepunch.Session
	role    protocol.Role
	paths   []holepunch.Path // Result.Paths(): the primary path first
	pathOf  []*socket        // the socket of each path
	socks   []*socket        // one per distinct socket
	tls     *tls.Config
	quic    *quic.Config // the caller's (a copy); nil for none
	timeout time.Duration

	mu               sync.Mutex
	conns            map[*Conn]struct{}
	listenersStopped bool // guarded by mu
	closed           bool // guarded by mu
	workers          *life.Group

	initializers sync.WaitGroup // listener attempts started under mu
	cleanupErr   error          // protected by mu
	dialers      sync.WaitGroup // started under mu before Close
	closeOnce    sync.Once
	closeErr     error
}

// DialAny dials the primary path first, then confirmed alternatives within
// one TransportTimeout. The Endpoint retains ownership of the session.
func (e *Endpoint) DialAny(ctx context.Context) (*Conn, error) {
	return e.dialPaths(ctx, nil)
}

// ErrNoBackup means every confirmed path uses the failed socket and remote.
var ErrNoBackup = errors.New("quicpath: no confirmed alternative")

// DialBackup dials a confirmed alternative to previous on this Endpoint.
// A different peer address on the same socket qualifies. A distinct socket
// to the same peer address also qualifies. The responder calls AcceptAny.
// The caller owns the decision to retire previous and authenticate the
// replacement at the application layer. If all alternatives fail, the
// caller can request a fresh punch over its control channel.
func (e *Endpoint) DialBackup(ctx context.Context, previous *Conn) (*Conn, error) {
	if previous == nil || previous.ep != e {
		return nil, errors.New("quicpath: previous connection belongs to another endpoint")
	}
	return e.dialPaths(ctx, previous)
}

func (e *Endpoint) dialPaths(ctx context.Context, previous *Conn) (*Conn, error) {
	if e.role != protocol.RoleInitiator {
		return nil, ErrRole
	}
	ctx, cancelAll := context.WithTimeout(ctx, e.timeout)
	defer cancelAll()
	deadline, _ := ctx.Deadline()
	var indices []int
	for i, path := range e.paths {
		if previous == nil || path.SocketIndex != previous.path.SocketIndex || path.RemoteAddr != previous.path.RemoteAddr {
			indices = append(indices, i)
		}
	}
	last := ErrNoBackup
	for pos, i := range indices {
		attempt, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(indices)-pos))
		c, err := e.Dial(attempt, i)
		cancel()
		if err == nil {
			return c, nil
		}
		last = err
		var te *quic.TransportError
		if ctx.Err() != nil || errors.Is(err, ErrRole) || errors.Is(err, ErrPin) || (errors.As(err, &te) && te.ErrorCode.IsCryptoError()) {
			break
		}
	}
	return nil, last
}

// AcceptAny waits up to one TransportTimeout for a connection on any
// confirmed path. The Endpoint keeps listening for later replacements.
func (e *Endpoint) AcceptAny(ctx context.Context) (*Conn, error) {
	if e.role != protocol.RoleResponder {
		return nil, ErrRole
	}
	ctx, stop := context.WithTimeout(ctx, e.timeout)
	defer stop()
	if len(e.paths) == 1 {
		return e.Accept(ctx, 0)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		c   *Conn
		err error
	}
	results := make(chan outcome, len(e.paths))
	for i := range e.paths {
		if !e.workers.Go("quic.accept", func(context.Context) {
			var r outcome
			if pe := life.Safe("quic.accept", func() { r.c, r.err = e.Accept(ctx, i) }); pe != nil {
				r.err = pe
			}
			results <- r
		}) {
			results <- outcome{err: ErrClosed}
		}
	}
	var chosen *Conn
	var last error
	for range e.paths {
		r := <-results
		if r.err != nil {
			last = r.err
			continue
		}
		if chosen == nil {
			chosen = r.c
			cancel()
		} else {
			_ = r.c.Close()
		}
	}
	if chosen != nil {
		return chosen, nil
	}
	return nil, last
}

// NewEndpoint takes over sess. Its pipes use tlsConf — a client
// configuration for the initiator, a server one for the responder; it must
// name an application protocol (NextProtos) — and quicConf, nil for the
// defaults (see the package documentation). Both are copied. On error, sess
// stays the caller's.
func NewEndpoint(sess *holepunch.Session, tlsConf *tls.Config, quicConf *quic.Config) (*Endpoint, error) {
	switch {
	case sess == nil:
		return nil, errors.New("quicpath: nil session")
	case tlsConf == nil || len(tlsConf.NextProtos) == 0:
		return nil, errors.New("quicpath: the TLS configuration must name an application protocol (NextProtos)")
	}
	res := sess.Result()
	if !res.Role.IsPunch() {
		return nil, fmt.Errorf("%w: role %q", ErrRole, res.Role)
	}
	e := &Endpoint{
		sess:    sess,
		role:    res.Role,
		paths:   res.Paths(),
		tls:     tlsConf.Clone(),
		timeout: res.TransportTimeout,
		conns:   make(map[*Conn]struct{}),
		workers: life.New(context.Background()),
	}
	if e.timeout <= 0 {
		e.timeout = defaultTransportTimeout
	}
	if quicConf != nil {
		e.quic = quicConf.Clone()
	}
	for _, pc := range sess.PacketConns() {
		e.socks = append(e.socks, &socket{pc: pc, changed: make(chan struct{})})
	}
	for i, p := range e.paths {
		e.paths[i].RemoteAddr = unmap(p.RemoteAddr)
		e.pathOf = append(e.pathOf, e.socks[p.SocketIndex])
	}
	return e, nil
}

// Session returns the session the Endpoint owns.
func (e *Endpoint) Session() *holepunch.Session { return e.sess }

// Paths returns the session's confirmed paths, the primary one first: the
// indexes of Dial and Accept.
func (e *Endpoint) Paths() []holepunch.Path {
	out := make([]holepunch.Path, len(e.paths))
	for i, p := range e.paths {
		out[i] = p.Clone()
	}
	return out
}

// Dial connects QUIC to the peer on path i (Paths); this side must be the
// initiator (ErrRole). It waits at most the session's TransportTimeout, in
// at most three attempts, and stops at once when the socket is closed — an
// error wrapping ErrClosed — or the peer fails the TLS handshake.
func (e *Endpoint) Dial(ctx context.Context, i int) (*Conn, error) {
	if e.role != protocol.RoleInitiator {
		return nil, fmt.Errorf("%w: the %s accepts", ErrRole, e.role)
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	p, s, err := e.path(i)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		e.mu.Unlock()
		return nil, err
	}
	if s.tr == nil {
		s.tr = &quic.Transport{Conn: s.pc}
	}
	s.dialing++
	e.dialers.Add(1)
	e.mu.Unlock()
	type outcome struct {
		qc  *quic.Conn
		err error
	}
	result := make(chan outcome)
	e.workers.Go("quic.dial", func(context.Context) {
		defer e.dialers.Done()
		defer e.dialEnded(s)
		var qc *quic.Conn
		var err error
		if pe := life.Safe("dial", func() { qc, err = e.dial(ctx, s.tr, p) }); pe != nil {
			err = pe
		}
		select {
		case result <- outcome{qc, err}:
		case <-ctx.Done():
			if qc != nil {
				_ = qc.CloseWithError(codeClosed, "closed")
			}
		}
	})
	select {
	case r := <-result:
		if r.err != nil {
			return nil, r.err
		}
		return e.track(r.qc, p)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-e.workers.Context().Done():
		return nil, ErrClosed
	}
}

// dialEnded closes a transport whose last dial was still initializing
// inside quic-go when Close took ownership of its socket.
func (e *Endpoint) dialEnded(s *socket) {
	e.mu.Lock()
	s.dialing--
	closeTransport := s.dialing == 0 && s.closeAfterDials
	e.mu.Unlock()
	if closeTransport {
		e.recordCleanup(s.close())
	}
}

func (e *Endpoint) dial(ctx context.Context, tr *quic.Transport, p holepunch.Path) (*quic.Conn, error) {
	conf := pathConfig(e.quic, p, e.timeout)
	remote := net.UDPAddrFromAddrPort(p.RemoteAddr)
	var last error
	for attempt := 1; ; attempt++ {
		qc, err := tr.Dial(ctx, remote, e.tls, conf)
		if err == nil {
			return qc, nil
		}
		last = err
		if attempt >= maxDialAttempts || ctx.Err() != nil || final(err) || !pause(ctx, dialRetryDelay) {
			break
		}
	}
	last = classify(last)
	return nil, fmt.Errorf("quicpath: dial %v: %w", p.RemoteAddr, last)
}

// Accept waits for the peer's QUIC connection on path i (Paths); this side
// must be the responder (ErrRole). It waits at most the session's
// TransportTimeout and takes connections from the path's confirmed peer
// address only; the transport refuses every other before its handshake.
func (e *Endpoint) Accept(ctx context.Context, i int) (*Conn, error) {
	if e.role != protocol.RoleResponder {
		return nil, fmt.Errorf("%w: the %s dials", ErrRole, e.role)
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	p, s, err := e.path(i)
	if err != nil {
		return nil, err
	}
	ln, err := e.listener(ctx, s, p)
	if err != nil {
		return nil, err
	}
	qc, err := s.accept(ctx, ln, p.RemoteAddr, func(a netip.AddrPort) bool {
		_, ok := e.pathFrom(s, a)
		return ok
	})
	if err != nil {
		return nil, fmt.Errorf("quicpath: accept from %v: %w", p.RemoteAddr, err)
	}
	return e.track(qc, p)
}

// Close closes every pipe, telling the peer, then the QUIC transports and
// the Session, and returns the Session's error. It is idempotent.
func (e *Endpoint) Close() error {
	return e.shutdown(true)
}

// shutdown closes the pipes and the transports, and the session if
// closeSession; only the first call acts.
func (e *Endpoint) shutdown(closeSession bool) error {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.workers.Fail(ErrClosed)
		var sockets []*socket
		for _, s := range e.socks {
			if s.dialing > 0 {
				s.closeAfterDials = true
			} else {
				sockets = append(sockets, s)
			}
		}
		conns := e.conns
		e.conns = nil
		e.mu.Unlock()
		for c := range conns {
			e.recordCleanup(closeResource(func() error { return c.qc.CloseWithError(codeClosed, "closed") }))
		}
		for _, s := range sockets {
			e.recordCleanup(s.close())
		}
		if !closeSession {
			e.initializers.Wait()
			e.dialers.Wait()
		}
		e.mu.Lock()
		failure := e.cleanupErr
		e.mu.Unlock()
		if closeSession || failure != nil {
			e.closeErr = closeResource(e.sess.Close)
		}
		e.closeErr = errors.Join(failure, e.closeErr)
	})
	return e.closeErr
}

// closeResource isolates a resource's external callbacks so cleanup can continue.
func closeResource(closeFn func() error) error {
	var err error
	if pe := life.Safe("quic.close", func() { err = closeFn() }); pe != nil {
		err = pe
	}
	if err != nil {
		return errors.Join(ErrCleanupFailed, err)
	}
	return nil
}

func (e *Endpoint) recordCleanup(err error) {
	if err != nil {
		e.mu.Lock()
		e.cleanupErr = errors.Join(e.cleanupErr, err)
		e.mu.Unlock()
	}
}

func (e *Endpoint) path(i int) (holepunch.Path, *socket, error) {
	if i < 0 || i >= len(e.paths) {
		return holepunch.Path{}, nil, fmt.Errorf("quicpath: no path %d (the session has %d)", i, len(e.paths))
	}
	return e.paths[i], e.pathOf[i], nil
}

func (e *Endpoint) listener(ctx context.Context, s *socket, p holepunch.Path) (*quic.Listener, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		e.mu.Unlock()
		return nil, err
	}
	if e.listenersStopped {
		e.mu.Unlock()
		return nil, ErrClosed
	}
	attempt := s.opening
	if attempt == nil {
		attempt = &listenAttempt{done: make(chan struct{})}
		s.opening = attempt
		e.initializers.Add(1)
		e.workers.Go("quic.listen", func(context.Context) {
			defer e.initializers.Done()
			e.listen(s, p, attempt)
		})
	}
	e.mu.Unlock()
	select {
	case <-attempt.done:
		return attempt.ln, attempt.err
	case <-e.workers.Context().Done():
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type listenAttempt struct {
	done chan struct{}
	ln   *quic.Listener
	err  error
}

// listen publishes one attempt's immutable result. A failed attempt keeps
// its slot until the transport has finished returning the socket.
func (e *Endpoint) listen(s *socket, p holepunch.Path, a *listenAttempt) {
	tr := &quic.Transport{Conn: s.pc}
	var ln *quic.Listener
	var err error
	if pe := life.Safe("listen", func() { ln, err = tr.Listen(e.tls, e.listenConfig(s, p)) }); pe != nil {
		err = pe
	}
	e.mu.Lock()
	if e.closed || e.listenersStopped {
		err = ErrClosed
	}
	if err == nil {
		s.tr, s.ln, a.ln = tr, ln, ln
		close(a.done)
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	failed := socket{tr: tr, ln: ln}
	cleanup := failed.close()
	e.recordCleanup(cleanup)
	a.err = fmt.Errorf("quicpath: listen: %w", errors.Join(err, cleanup))
	e.mu.Lock()
	if cleanup == nil {
		s.opening = nil
	}
	close(a.done)
	e.mu.Unlock()
}

// listenConfig is the configuration of s's listener: each incoming
// connection gets the configuration of its path, found by its address, and
// one from any other address is refused before its handshake. The
// caller's GetConfigForClient, if any, picks the base configuration.
func (e *Endpoint) listenConfig(s *socket, first holepunch.Path) *quic.Config {
	conf := pathConfig(e.quic, first, e.timeout)
	var user func(*quic.ClientInfo) (*quic.Config, error)
	if e.quic != nil {
		user = e.quic.GetConfigForClient
	}
	conf.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		var p holepunch.Path
		a, ok := addrPort(info.RemoteAddr)
		if ok {
			p, ok = e.pathFrom(s, a)
		}
		if !ok {
			return nil, errUnexpectedPeer
		}
		base := e.quic
		if user != nil {
			var c *quic.Config
			var err error
			if pe := life.Safe("GetConfigForClient", func() { c, err = user(info) }); pe != nil {
				return nil, pe
			}
			if err != nil {
				return nil, err
			}
			if c != nil {
				base = c
			}
		}
		return pathConfig(base, p, e.timeout), nil
	}
	return conf
}

// pathFrom returns the path on s whose peer address is a.
func (e *Endpoint) pathFrom(s *socket, a netip.AddrPort) (holepunch.Path, bool) {
	for i, p := range e.paths {
		if e.pathOf[i] == s && p.RemoteAddr == a {
			return p, true
		}
	}
	return holepunch.Path{}, false
}

// track registers a new pipe, or closes it if the Endpoint closed
// meanwhile.
func (e *Endpoint) track(qc *quic.Conn, p holepunch.Path) (*Conn, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = qc.CloseWithError(codeClosed, "closed")
		return nil, ErrClosed
	}
	c := &Conn{qc: qc, path: p, ep: e}
	e.conns[c] = struct{}{}
	e.mu.Unlock()
	// A pipe that dies on its own is forgotten too, so that an Endpoint
	// redialing its paths for a long time keeps no dead ones.
	context.AfterFunc(qc.Context(), func() { e.untrack(c) })
	return c, nil
}

// untrack forgets a closed pipe.
func (e *Endpoint) untrack(c *Conn) {
	e.mu.Lock()
	delete(e.conns, c)
	e.mu.Unlock()
}

// stopListening closes the responder's listeners; the pipes stay.
func (e *Endpoint) stopListening() {
	e.mu.Lock()
	e.listenersStopped = true
	e.mu.Unlock()
	for _, s := range e.socks {
		e.mu.Lock()
		ln := s.ln
		e.mu.Unlock()
		if ln != nil {
			_ = ln.Close()
		}
	}
}

// socket is one distinct socket of the session and the QUIC transport that
// reads it.
type socket struct {
	dialing int            // active dial workers under Endpoint.mu
	opening *listenAttempt // current or successful initialization, guarded by Endpoint.mu
	pc      net.PacketConn
	tr      *quic.Transport // set once, under Endpoint.mu
	ln      *quic.Listener  // the responder's; set once, under Endpoint.mu

	mu              sync.Mutex
	parked          map[netip.AddrPort]*quic.Conn // accepted for another path, by peer address
	changed         chan struct{}                 // closed and replaced when accepting or parked changes
	accepting       bool                          // an Accept is reading ln
	closeAfterDials bool                          // guarded by Endpoint.mu; last dial worker owns transport cleanup
}

// accept returns the next connection from peer: one parked for it, or the
// next one ln accepts. One Accept at a time reads ln; a connection it gets
// for another path of the socket is parked for that path, and the waiting
// Accepts look again.
func (s *socket) accept(ctx context.Context, ln *quic.Listener, peer netip.AddrPort, known func(netip.AddrPort) bool) (*quic.Conn, error) {
	for {
		s.mu.Lock()
		if qc := s.parked[peer]; qc != nil {
			delete(s.parked, peer)
			s.mu.Unlock()
			if qc.Context().Err() != nil {
				continue // it died while parked: wait for the next one
			}
			return qc, nil
		}
		if s.accepting {
			wait := s.changed
			s.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		s.accepting = true
		s.mu.Unlock()

		qc, err := ln.Accept(ctx)
		var (
			got     *quic.Conn
			discard *quic.Conn
			code    quic.ApplicationErrorCode
			from    netip.AddrPort
		)
		if err == nil {
			from, _ = addrPort(qc.RemoteAddr())
		}
		s.mu.Lock()
		s.accepting = false
		if err == nil {
			switch {
			case from == peer:
				got = qc
			case known(from):
				if s.parked == nil {
					s.parked = make(map[netip.AddrPort]*quic.Conn)
				}
				discard, code = s.parked[from], codeSuperseded
				s.parked[from] = qc
			default:
				discard, code = qc, codeUnexpectedPeer
			}
		}
		close(s.changed)
		s.changed = make(chan struct{})
		s.mu.Unlock()
		if discard != nil {
			_ = discard.CloseWithError(code, "")
		}
		if err != nil {
			return nil, err
		}
		if got != nil {
			return got, nil
		}
	}
}

// close closes the parked connections, the listener and the transport; the
// socket itself stays open.
func (s *socket) close() error {
	var err error
	s.mu.Lock()
	parked := s.parked
	s.parked = nil
	s.mu.Unlock()
	for _, qc := range parked {
		err = errors.Join(err, closeResource(func() error { return qc.CloseWithError(codeClosed, "closed") }))
	}
	if s.ln != nil {
		err = errors.Join(err, closeResource(s.ln.Close))
	}
	if s.tr != nil {
		err = errors.Join(err, closeResource(s.tr.Close))
		// Transport.Close interrupts its read loop but ignores deadline errors.
		// Verify the socket is readable again before returning ownership.
		err = errors.Join(err, closeResource(func() error { return s.tr.Conn.SetReadDeadline(time.Time{}) }))
	}
	return err
}

// pathConfig completes base (nil for none) with the path's defaults: the
// keepalive advice as keep-alive period and idle timeout, the transport
// timeout as handshake idle timeout. Fields base sets are kept.
func pathConfig(base *quic.Config, p holepunch.Path, transport time.Duration) *quic.Config {
	c := &quic.Config{}
	if base != nil {
		c = base.Clone()
	}
	c.GetConfigForClient = nil
	if c.HandshakeIdleTimeout <= 0 {
		c.HandshakeIdleTimeout = transport
	}
	if c.MaxIdleTimeout <= 0 {
		c.MaxIdleTimeout = p.Keepalive.Timeout
		if c.MaxIdleTimeout <= 0 {
			c.MaxIdleTimeout = defaultIdleTimeout
		}
	}
	if c.KeepAlivePeriod <= 0 {
		c.KeepAlivePeriod = p.Keepalive.Interval
		if c.KeepAlivePeriod <= 0 || c.KeepAlivePeriod >= c.MaxIdleTimeout {
			c.KeepAlivePeriod = c.MaxIdleTimeout / 3
		}
	}
	return c
}

// Only an explicit remote refusal may clear up on the next attempt.
func final(err error) bool {
	var te *quic.TransportError
	return !errors.As(err, &te) || !te.Remote || te.ErrorCode != quic.ConnectionRefused
}

// pause waits d unless ctx ends first; it reports whether the wait
// completed.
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

// addrPort returns a socket address as an AddrPort, IPv4-mapped addresses
// unmapped.
func addrPort(a net.Addr) (netip.AddrPort, bool) {
	switch a := a.(type) {
	case nil:
		return netip.AddrPort{}, false
	case *net.UDPAddr:
		if a == nil {
			return netip.AddrPort{}, false
		}
		return unmap(a.AddrPort()), true
	}
	var address string
	if pe := life.Safe("quic.peerAddress", func() { address = a.String() }); pe != nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return unmap(ap), true
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
