package quicpath

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/authorize"
	"github.com/djylb/holepunch/internal/errs"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/socketconfig"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
	"github.com/quic-go/quic-go"
)

// EndpointConfig configures a reusable QUIC endpoint. Zero timeouts use
// the defaults. Negative timeouts leave the corresponding stage unlimited.
type EndpointConfig struct {
	Env     hp.Env
	Policy  hp.Policy
	Sockets hp.SocketOptions
	ALPN    string
	QUIC    *quic.Config
	// Certificate is the TLS identity both directions present. Its leaf's
	// SHA-256 is the pin LocalPin reports and the signal carries. Nil
	// generates a fresh self-signed certificate for the endpoint.
	Certificate    *tls.Certificate
	OpenTimeout    time.Duration
	AttemptTimeout time.Duration
}

// OpenFunc transfers a new dedicated, authenticated signal for one attempt.
type OpenFunc func(context.Context, hp.AttemptInfo) (hp.Signal, error)

// PathOptions binds local authorization and identity checks to a peer.
type PathOptions struct {
	// Peer is the remote identity. If empty, VerifyPeer is skipped and TLS
	// still verifies the certificate pin carried by the authenticated signal.
	Peer                        hp.PeerID
	VerifyPeer                  func(hp.PeerID, [32]byte) error
	ExpectRole                  protocol.Role
	Mode                        protocol.SessionMode
	InteractiveOnly             bool
	WaitForNetworkOnLongBackoff bool
}

// EndpointDiag records the effective port policy and most recent failure.
type EndpointDiag struct {
	LocalPort   uint16
	PortInUse   bool
	PortInUseAt time.Time
	LastFailure error
	FailedAt    time.Time
}

// Endpoint owns a certificate, shared port registry and all its deliveries.
// An Endpoint must not be copied after construction.
type Endpoint struct {
	cfg        EndpointConfig
	id         *identity
	ports      hp.SharedPorts
	ctx        context.Context
	cancel     context.CancelCauseFunc
	mu         sync.Mutex
	owned      map[io.Closer]struct{}
	generation uint64
	diag       EndpointDiag
	active     sync.WaitGroup
	closeOnce  sync.Once
	skipOnce   bool
	closed     bool
	closeErr   error
}

// NewEndpoint validates and copies cfg, and creates a fresh identity. UDP
// sockets are opened on demand when a connection is attempted.
func NewEndpoint(cfg EndpointConfig) (*Endpoint, error) {
	var err error
	cfg.Sockets.LocalAddrs, cfg.Sockets.Limits, err = socketconfig.Copy(cfg.Sockets.LocalAddrs, cfg.Sockets.MaxPaths, cfg.Sockets.Limits)
	if err != nil {
		return nil, invalid(err.Error())
	}
	cfg.Sockets.Families, err = socketconfig.Families(cfg.Sockets.Families, cfg.Sockets.LocalAddrs)
	if err != nil {
		return nil, invalid(err.Error())
	}
	if len(cfg.ALPN) > 255 {
		return nil, invalid("alpn")
	}
	for _, optional := range []any{cfg.Policy, cfg.Env.Clock, cfg.Env.Net, cfg.Sockets.PortMapper} {
		if optional != nil && life.IsNil(optional) {
			return nil, invalid("typed_nil_config")
		}
	}
	if c := cfg.QUIC; c != nil {
		if c.Allow0RTT || c.GetConfigForClient != nil || c.AllowConnectionWindowIncrease != nil || c.Tracer != nil || c.TokenStore != nil {
			return nil, invalid("quic_config")
		}
		supported := quic.SupportedVersions()
		for _, version := range c.Versions {
			if !slices.Contains(supported, version) {
				return nil, invalid("quic_version")
			}
		}
		cfg.QUIC = c.Clone()
		cfg.QUIC.Versions = slices.Clone(c.Versions)
	}
	cfg.ALPN = cmp.Or(cfg.ALPN, "holepunch-direct/1")
	cfg.Env.Clock = timeshim.Or(cfg.Env.Clock)
	if cfg.Env.Net == nil {
		cfg.Env.Net = hp.SystemNetwork()
	}
	// The registry keys sockets by network identity. The injection itself
	// can be a non-comparable Go value.
	cfg.Env.Net = &struct{ hp.Network }{cfg.Env.Net}
	cfg.OpenTimeout = cmp.Or(cfg.OpenTimeout, 15*time.Second)
	cfg.AttemptTimeout = cmp.Or(cfg.AttemptTimeout, 240*time.Second)
	var id *identity
	if cfg.Certificate != nil {
		if len(cfg.Certificate.Certificate) == 0 || cfg.Certificate.PrivateKey == nil {
			return nil, invalid("certificate")
		}
		leaf := cfg.Certificate.Certificate[0]
		id = &identity{cert: *cfg.Certificate, pin: sha256.Sum256(leaf)}
	} else if p := life.Safe("endpoint.identity", func() { id, err = newIdentity(cfg.Env.Clock.Now()) }); p != nil {
		return nil, p
	}
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	return &Endpoint{
		cfg: cfg, id: id, ctx: ctx, cancel: cancel,
		owned: make(map[io.Closer]struct{}), generation: 1,
		diag: EndpointDiag{LocalPort: cfg.Sockets.LocalPort},
	}, nil
}

func invalid(detail string) error {
	return &hp.Error{Reason: protocol.ReasonInvalidArgument, Detail: protocol.Detail(detail)}
}

// LocalPin returns the SHA-256 digest of this endpoint's certificate.
func (e *Endpoint) LocalPin() [32]byte {
	if e == nil || e.id == nil {
		return [32]byte{}
	}
	return e.id.pin
}

func (e *Endpoint) pathClock() timeshim.Clock {
	if e == nil {
		return timeshim.Real
	}
	return timeshim.Or(e.cfg.Env.Clock)
}

// Diagnose returns a snapshot independent of future attempts.
func (e *Endpoint) Diagnose() EndpointDiag {
	if e == nil {
		return EndpointDiag{}
	}
	e.mu.Lock()
	d := e.diag
	e.mu.Unlock()
	d.LastFailure = errs.Snapshot(d.LastFailure)
	return d
}

// SetLocalPort sets the next attempt's port and clears any recorded conflict.
// Reapplying the same port also starts a new configuration generation.
func (e *Endpoint) SetLocalPort(port uint16) error {
	if e == nil || e.id == nil {
		return invalid("endpoint")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return hp.ErrClosed
	}
	e.generation++
	e.diag.LocalPort = port
	e.diag.PortInUse = false
	e.diag.PortInUseAt = time.Time{}
	e.skipOnce = false
	return nil
}

// port selects a fixed or temporary port. A supervised path keeps its own
// one-shot tuple-conflict marker. Single calls share only the endpoint marker.
func (e *Endpoint) port(skip *uint64) (port uint16, generation uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	port = e.diag.LocalPort
	if e.diag.PortInUse {
		port = 0
	}
	if skip != nil {
		if *skip == e.generation {
			port = 0
		}
		*skip = 0
	} else if e.skipOnce {
		e.skipOnce = false
		port = 0
	}
	return port, e.generation
}

// A one-shot tuple exemption is consumed by an actual UDP attempt. If
// authorization or its factory ended first, return that reservation.
func (e *Endpoint) returnUnusedPort(port uint16, gen uint64, skip *uint64) {
	if port != 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen != e.generation || e.diag.LocalPort == 0 || e.diag.PortInUse {
		return
	}
	if skip != nil {
		*skip = gen
	} else {
		e.skipOnce = true
	}
}

func (e *Endpoint) failed(err error, port uint16, gen uint64, skip *uint64) {
	used := errors.Is(err, hp.ErrLocalPortInUse)
	collision := errors.Is(err, hp.ErrLocalPathInUse)
	at := e.pathClock().Now()
	snapshot := errs.Snapshot(err)
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen != e.generation {
		return
	}
	e.diag.LastFailure, e.diag.FailedAt = snapshot, at
	if port == 0 {
		return
	}
	switch {
	case used:
		e.diag.PortInUse, e.diag.PortInUseAt = true, at
	case collision && skip != nil:
		*skip = gen
	case collision:
		e.skipOnce = true
	}
}

func (e *Endpoint) pathContext(parent context.Context, opt PathOptions) (context.Context, func(), error) {
	if life.IsNil(parent) || e == nil || e.id == nil {
		return nil, nil, invalid("context_or_endpoint")
	}
	if err := life.Cause(parent); err != nil {
		return nil, nil, err
	}
	if opt.ExpectRole != "" && !opt.ExpectRole.IsPunch() {
		return nil, nil, invalid("role")
	}
	if !opt.Mode.Valid() || opt.InteractiveOnly && opt.Mode == protocol.ModeBackground {
		return nil, nil, invalid("mode")
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, nil, hp.ErrClosed
	}
	e.active.Add(1)
	e.mu.Unlock()
	ctx, cancel := context.WithCancelCause(parent)
	stop := context.AfterFunc(e.ctx, func() { cancel(hp.ErrClosed) })
	return ctx, func() { stop(); cancel(context.Canceled); e.active.Done() }, nil
}

func (e *Endpoint) own(v io.Closer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return hp.ErrClosed
	}
	e.owned[v] = struct{}{}
	return nil
}

func (e *Endpoint) forget(v io.Closer) {
	e.mu.Lock()
	delete(e.owned, v)
	e.mu.Unlock()
}

func (e *Endpoint) noteCleanup(err error) {
	if err == nil {
		return
	}
	e.mu.Lock()
	if e.closed {
		e.closeErr = errors.Join(e.closeErr, err)
	}
	e.mu.Unlock()
}

// Close cancels pending attempts, releases all outstanding paths and sets,
// and waits for their resources to be returned.
func (e *Endpoint) Close() error {
	if e == nil || e.id == nil {
		return nil
	}
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		owned := e.owned
		e.owned = nil
		e.mu.Unlock()
		e.cancel(hp.ErrClosed)
		for v := range owned {
			e.noteCleanup(v.Close())
		}
		e.active.Wait()
	})
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closeErr
}

// Connect consumes sig and returns one mutually pinned direct connection.
func (e *Endpoint) Connect(ctx context.Context, sig hp.Signal, opt PathOptions) (*Direct, error) {
	_, d, err := e.supplied(ctx, sig, opt, true)
	return d, err
}

// ConnectSet consumes sig and hands the confirmed UDP routes to a set.
// Each subsequent Open performs a full authenticated handshake.
func (e *Endpoint) ConnectSet(ctx context.Context, sig hp.Signal, opt PathOptions) (*TransportSet, error) {
	set, _, err := e.supplied(ctx, sig, opt, false)
	return set, err
}

func (e *Endpoint) supplied(ctx context.Context, sig hp.Signal, opt PathOptions, private bool) (*TransportSet, *Direct, error) {
	ctx, release, err := e.pathContext(ctx, opt)
	if err != nil {
		return nil, nil, errors.Join(err, closeSignal(sig))
	}
	defer release()
	if life.IsNil(sig) {
		return nil, nil, invalid("signal")
	}
	opt.Peer = slices.Clone(opt.Peer)
	info := hp.AttemptInfo{Peer: opt.Peer, Role: opt.ExpectRole, Number: 1, Mode: cmp.Or(opt.Mode, protocol.ModeInteractive)}
	return e.attempt(ctx, sig, nil, opt, info, nil, private)
}

func (e *Endpoint) deliver(ctx context.Context, open OpenFunc, opt PathOptions, info hp.AttemptInfo, skip *uint64) (*Direct, error) {
	_, d, err := e.attempt(ctx, nil, open, opt, info, skip, true)
	return d, err
}

func closeSignal(sig hp.Signal) error {
	if life.IsNil(sig) {
		return nil
	}
	var err error
	if pe := life.Safe("signal.close", func() { err = sig.Close() }); pe != nil {
		return pe
	}
	return err
}

func bounded(ctx context.Context, clock timeshim.Clock, d time.Duration) (context.Context, context.CancelFunc) {
	if d < 0 {
		return context.WithCancel(ctx)
	}
	return timeshim.WithTimeout(ctx, clock, d)
}

func (e *Endpoint) attempt(ctx context.Context, sig hp.Signal, open OpenFunc, opt PathOptions, info hp.AttemptInfo, skip *uint64, private bool) (set *TransportSet, d *Direct, err error) {
	port, gen := e.port(skip)
	var punched, punchFailed bool
	// The input remains ours until Punch takes it. The same cleanup covers
	// a factory returning a handle and an error together, and a late return.
	defer func() {
		if !punched {
			e.returnUnusedPort(port, gen, skip)
		}
		if sig != nil {
			if cerr := closeSignal(sig); cerr != nil {
				e.noteCleanup(cerr)
				err = errors.Join(err, cerr)
			}
		}
		if err != nil && ctx.Err() == nil {
			// Only the UDP engine can report a conflict on this port. A
			// factory, verifier, or policy may wrap an unrelated bind error.
			if !punchFailed {
				port = 0
			}
			if pe := life.Safe("endpoint.failure", func() { e.failed(err, port, gen, skip) }); pe != nil {
				err = errors.Join(err, pe)
			}
		}
	}()
	pe := life.Safe("endpoint.attempt", func() {
		attempt, stop := bounded(ctx, e.pathClock(), e.cfg.AttemptTimeout)
		defer stop()
		func() {
			before, cancel := bounded(attempt, e.pathClock(), e.cfg.OpenTimeout)
			defer cancel()
			info, err = authorize.Attempt(before, e.cfg.Policy, info, opt.InteractiveOnly)
			if err == nil && open != nil {
				sig, err = open(before, info)
			}
			if cause := life.Cause(before); cause != nil {
				err = cause
			}
		}()
		if err != nil {
			return
		}
		if life.IsNil(sig) {
			err = invalid("signal")
			return
		}
		sockets := e.cfg.Sockets
		sockets.LocalPort = port
		input := sig
		sig = nil
		var session *hp.Session
		punched = true
		session, err = hp.Punch(attempt, input, hp.Options{
			Env: e.cfg.Env, Sockets: sockets, SharedPorts: &e.ports,
			ExpectRole: opt.ExpectRole, Mode: info.Decided,
			TransportMode: transportMode, TransportData: e.id.data(),
		})
		if err != nil {
			punchFailed = true
			return
		}
		set, err = newTransportSet(e, session, opt, private)
		if err == nil && private {
			d, err = set.OpenAny(attempt)
		}
		if cause := life.Cause(attempt); cause != nil {
			err = cause
		}
	})
	if pe != nil {
		err = pe
	}
	if cause := life.Cause(ctx); cause != nil {
		err = cause
	}
	if err != nil && set != nil {
		err = errors.Join(err, set.Close())
		set = nil
		d = nil
	}
	return set, d, err
}
