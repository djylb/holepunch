package portmapper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/netmon"
	"github.com/djylb/timeshim"
)

const (
	purposePortmap = "portmap" // the Network.ListenPacket purpose of every request socket
	pcpServerPort  = 5351      // PCP and NAT-PMP
	ssdpPort       = 1900

	// releaseTimeout bounds release and Close.
	releaseTimeout = 2 * time.Second
	// joinReserve is the part of Close's bound kept for joining the group
	// after the releases; every goroutine has been cancelled by then.
	joinReserve = 200 * time.Millisecond
	// minJoin keeps the join bound positive: life.Group.Close replaces a
	// non-positive bound with its 2 s default.
	minJoin = 50 * time.Millisecond
	// compensateTimeout bounds the delete sent for a mapping whose create
	// request was never answered.
	compensateTimeout = 500 * time.Millisecond
)

// Fault injection points.
const (
	pointMap   = "portmap.map"   // before each mapping request
	pointRenew = "portmap.renew" // before each renewal
)

// elapsedClock returns a clock on base whose time and timers count the time
// the machine sleeps, as leases do at the gateway, and that changes of the wall
// clock do not move. Timers notice a sleep within a minute or by timeshim.Wake.
// Without a pending timer the clock has none of its own.
func elapsedClock(base timeshim.Clock) timeshim.Clock {
	return timeshim.Wall(timeshim.NewAlarms(base, timeshim.NewTimeline(base).Check))
}

// Mapper creates port mappings on the local gateway and renews them until
// they are released or the Mapper is closed. It satisfies
// holepunch.PortMapper and is safe for concurrent use.
//
// Stability: beta.
type Mapper struct {
	cfg Config
	g   *life.Group    // every goroutine of the Mapper; its context ends when Close starts
	clk timeshim.Clock // see elapsedClock; every time but the bounds of requests
	gw  gatewayCache

	// cleanup bounds the deletes that run in the group after Map has moved
	// on. They outlive the group's context, which Close cancels first; Close
	// cancels cleanup when its releases are due, so that they cannot hold up
	// the join.
	cleanup     context.Context
	stopCleanup context.CancelFunc

	closeErr  error
	closeOnce sync.Once

	mu       sync.Mutex
	closed   bool
	watching bool // whether watch was started
	leases   map[*Lease]struct{}

	news    news
	rewatch chan struct{} // holds a token when a lease came, went or moved

	// Set by New; tests in this package replace them before the first Map.
	discover      func(ctx context.Context, local netip.Addr) (netip.Addr, error)
	pcpPort       uint16 // PCP and NAT-PMP port on the gateway
	ssdpPort      uint16 // unicast SSDP port on the gateway
	ssdpMulticast bool   // also search the SSDP multicast group
	hostState     func() string
	neighbor      func(local, addr netip.Addr) string // the MAC of addr, or ""
	subscribe     func(c chan<- struct{}, opts netmon.NotifyOptions) (stop func(), err error)
	listen        func(local netip.Addr, group netip.AddrPort) (net.PacketConn, error)
}

// New returns a Mapper. It starts no goroutine and opens no socket until
// Map or Open is called. Both require Config.Network.
func New(cfg Config) *Mapper {
	cfg = cfg.withDefaults()
	m := &Mapper{
		cfg:           cfg,
		g:             life.New(context.Background()),
		clk:           elapsedClock(timeshim.Real),
		leases:        make(map[*Lease]struct{}),
		discover:      cfg.Gateway,
		pcpPort:       pcpServerPort,
		ssdpPort:      ssdpPort,
		ssdpMulticast: true,
		rewatch:       make(chan struct{}, 1),
		hostState:     systemHostState,
		neighbor:      systemNeighbor,
		subscribe:     netmon.Notify,
		listen:        listenMulticast,
	}
	m.cleanup, m.stopCleanup = context.WithCancel(context.Background())
	if m.discover == nil {
		m.discover = func(_ context.Context, local netip.Addr) (netip.Addr, error) {
			return SystemGateway(local)
		}
	}
	return m
}

// Map asks the gateway to forward a UDP port to conn's local port and renews
// the mapping until release is called or the Mapper is closed. conn is only
// inspected (LocalAddr): it is neither wrapped nor read, written or closed.
//
// policy selects the methods (a nil Enable* field means enabled) and the
// lease to request (LeaseSeconds 0 means one hour; other values are clamped
// to [60 s, 24 h]). Only IPv4 is supported (see [Mapper.Open] for the rest), and a socket should be mapped at
// most once at a time. Map returns within Config.DiscoverTimeout plus twice
// Config.AttemptTimeout, or earlier when ctx ends; when Close runs meanwhile,
// it may take up to 2 s more to delete what it had created.
//
// release stops the renewal goroutine and then deletes the mapping. It is
// idempotent and safe for concurrent use, returns within 2 s, never closes
// conn, and every call returns the result of the first. The caller should
// call it before closing conn.
//
// Map never panics: a panic inside it is returned as an error that is or
// wraps a *holepunch.PanicError. After Close, Map returns an error wrapping
// net.ErrClosed.
func (m *Mapper) Map(ctx context.Context, conn net.PacketConn, policy protocol.PortMappingPolicy) (info protocol.PortMappingInfo, release func() error, err error) {
	l, err := m.open(ctx, "portmapper.Map", policy, func() (target, error) {
		ap, err := localAddr(conn)
		to := target{addr: ap.Addr(), port: mappedPort{proto: udp, number: ap.Port()}}
		if err == nil && !to.addr.Unmap().Is4() && !to.addr.IsUnspecified() {
			err = fmt.Errorf("%w: conn is bound to IPv6 address %s", ErrUnsupported, to.addr)
		}
		return to, err
	})
	if err != nil {
		return protocol.PortMappingInfo{}, nil, err
	}
	return l.granted, l.Close, nil
}

// CurrentMapping looks up the live opening for an initial Map grant.
// A lost opening has an empty External until renewal succeeds. After
// release, including an owner-initiated revocation, ok is false.
func (m *Mapper) CurrentMapping(grant protocol.PortMappingInfo) (info protocol.PortMappingInfo, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for l := range m.leases {
		if l.granted == grant && l.ctx.Err() == nil {
			info, _ = l.Info()
			return info, true
		}
	}
	return protocol.PortMappingInfo{}, false
}

// Request describes an opening in the gateway.
type Request struct {
	// Network is the transport: "tcp" or "udp".
	Network string
	// Internal is the address and port to open. An IPv4 address asks for a
	// port mapping and an IPv6 address for an opening in the gateway's
	// firewall. An unspecified address stands for this host's outbound IPv4
	// address.
	Internal netip.AddrPort
	// ExternalPort is the external port to suggest. Zero suggests the
	// internal port. The gateway may choose another one, unless Exact is set.
	ExternalPort uint16
	// Exact insists on the external port. When the gateway has given it to
	// somebody else, or opens another one, which is then given back, Open
	// fails with a [PortTakenError]. The Lease holds that port or none.
	Exact bool
	// OtherDevice says that Internal belongs to another device behind the
	// same gateway: the request is sent from this host's own address on that
	// device's behalf. PCP does so with its THIRD_PARTY option and UPnP by
	// naming the device. Many gateways refuse either.
	OtherDevice bool
	// SameGateway holds the Lease to the gateway that has the opening, for a
	// program that has to decide anew whether to ask in another network. When
	// this host changed its network, or the gateway turns out to be another
	// one, the Lease ends as by [Lease.Leave], without a request, and closes
	// [Lease.Done]. Only Config.Watch tells of a change at once; otherwise it
	// shows when the next renewal is due. It may have been the same network
	// after all: Open with the Claim takes the opening over then.
	SameGateway bool
	// Description is what a UPnP gateway shows as the name of the opening.
	// It also tells the opening from what others made for the same port, so
	// keep it the same from one run to the next. Empty means "holepunch".
	Description string
	// Claim is that of an opening an earlier Lease left behind, by
	// [Lease.Leave] or in a crash, or the zero value. When the opening is for the same Internal and
	// the same gateway, Open takes it over. Otherwise Open removes it where it
	// can, as [Mapper.Remove] does, and opens anew. Either way it suggests the
	// external port of before if ExternalPort is zero. An opening that a Lease
	// of this Mapper holds is nobody's leftover and stays as it is.
	Claim Claim
	// Policy selects the methods and the lease, as for [Mapper.Map]. NAT-PMP
	// cannot open IPv6 addresses or other devices and is left out for them.
	Policy protocol.PortMappingPolicy
}

// Open asks the gateway for the opening req describes and keeps it renewed
// until the Lease or the Mapper is closed, or [Lease.Leave]. ctx bounds the setup only. Open
// has the time bounds and errors of [Mapper.Map]; a Claim can take it twice
// Config.AttemptTimeout more. The caller owns the socket
// behind req.Internal and should close the Lease before it. TCP and UDP may
// share a port number. Open each transport only once per internal endpoint.
func (m *Mapper) Open(ctx context.Context, req Request) (*Lease, error) {
	to := target{addr: req.Internal.Addr(), port: mappedPort{number: req.Internal.Port()}, external: req.ExternalPort, exact: req.Exact, device: req.OtherDevice, stay: req.SameGateway, description: req.Description, claim: req.Claim}
	switch req.Network {
	case "tcp":
		to.port.proto = tcp
	case "udp":
		to.port.proto = udp
	default:
		return nil, fmt.Errorf("portmapper: unknown network %q", req.Network)
	}
	if to.external == 0 && req.Claim.Network == req.Network {
		to.external = req.Claim.External.Port()
	}
	if m.holds(req.Claim) {
		to.claim = Claim{}
	}
	if req.Exact && to.ipv6() && req.ExternalPort != 0 && req.ExternalPort != req.Internal.Port() {
		return nil, errors.New("portmapper: an IPv6 address keeps its port outside")
	}
	return m.open(ctx, "portmapper.Open", req.Policy, func() (target, error) { return to, nil })
}

// stateBefore is the host's state ahead of the opening that starts the watch,
// which compares with it: a move during the opening counts as one.
func (m *Mapper) stateBefore() string {
	m.mu.Lock()
	watched := !m.cfg.Watch || m.watching
	m.mu.Unlock()
	if watched {
		return ""
	}
	return m.hostState()
}

func (m *Mapper) open(ctx context.Context, where string, policy protocol.PortMappingPolicy, resolve func() (target, error)) (l *Lease, err error) {
	err = m.call(ctx, where, func(ctx context.Context) error {
		to, err := resolve()
		if err != nil {
			return err
		}
		if to.external == 0 {
			to.external = to.port.number
		}
		if to.description == "" {
			to.description = upnpMappingDescription
		}
		before := m.stateBefore()
		op, err := m.obtain(ctx, policy, to)
		if err != nil {
			return err
		}
		l, err = m.register(policy, to, op, before)
		return err
	})
	return l, err
}

// call runs fn, the body of an exported method, behind a recover boundary and
// with a context that also ends when the Mapper closes.
func (m *Mapper) call(ctx context.Context, where string, fn func(ctx context.Context) error) (err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	perr := life.Safe(where, func() {
		if m.isClosed() {
			err = errMapperClosed
			return
		}
		if life.IsNil(m.cfg.Network) {
			err = errNoNetwork
			return
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(m.g.Context(), cancel)
		defer stop()
		err = fn(ctx)
	})
	if perr != nil {
		return perr
	}
	return err
}

// Close deletes every mapping the Mapper still holds, which those that
// [Lease.Leave] left are not, makes in-flight calls
// to Map and Open return net.ErrClosed (each deletes what it created) and joins
// the Mapper's goroutines. It is idempotent and safe for concurrent use,
// returns within about 2 s, and every call returns the first error.
func (m *Mapper) Close() error {
	m.closeOnce.Do(func() {
		if perr := life.Safe("portmapper.Close", func() { m.closeErr = m.shutdown() }); perr != nil {
			m.closeErr = perr
		}
	})
	return m.closeErr
}

func (m *Mapper) shutdown() error {
	deadline := time.Now().Add(releaseTimeout)
	cleanupBy := deadline.Add(-joinReserve)
	m.mu.Lock()
	m.closed = true
	leases := make([]*Lease, 0, len(m.leases))
	for l := range m.leases {
		leases = append(leases, l)
	}
	m.mu.Unlock()
	// Cancelling the group first aborts the Maps in flight, their attempts,
	// the gateway lookup and every renewal, while the group still accepts the
	// release goroutines below.
	m.g.Fail(errMapperClosed)
	// The background deletes of mappings that those Maps created but do not
	// hand out get as long as the releases; then they are cancelled, so that
	// the join that follows stays within the bound.
	stopTimer := time.AfterFunc(time.Until(cleanupBy), m.stopCleanup)
	defer stopTimer.Stop()

	results := make(chan error, len(leases))
	for _, l := range leases {
		m.background("portmap.release", func(context.Context) {
			var err error
			defer func() { results <- err }()
			err = l.releaseBy(cleanupBy)
		})
	}
	var first error
	for range leases {
		if err := <-results; err != nil && first == nil {
			first = err
		}
	}
	if err := m.g.Close(max(time.Until(deadline), minJoin)); err != nil && first == nil {
		first = err
	}
	m.stopCleanup()
	if n := m.g.Stats().Leaked; n > 0 && first == nil {
		first = fmt.Errorf("portmapper: close: %d goroutines still running", n)
	}
	return first
}

// background runs fn in a goroutine of the group, behind its own recover
// boundary so that a panic fails fn and not the Mapper, and passes it the
// cleanup context. Once Close is joining the group, fn runs in the calling
// goroutine with a background context instead, so cleanup work is never
// skipped. That cannot delay the join: the callers are not goroutines of the
// group, except for the renewals, and Close has waited for those by then.
func (m *Mapper) background(name string, fn func(ctx context.Context)) {
	if !m.g.Go(name, func(context.Context) { _ = life.Safe(name, func() { fn(m.cleanup) }) }) {
		_ = life.Safe(name, func() { fn(context.Background()) })
	}
}

// discard deletes, best effort and in the background, a mapping that Map
// created or may have created but does not hand out.
func (m *Mapper) discard(r remover) {
	m.background("portmap.discard", func(ctx context.Context) { removeWithin(ctx, r, compensateTimeout) })
}

// register hands a created mapping to a new lease, or deletes it when Close
// has started meanwhile.
func (m *Mapper) register(policy protocol.PortMappingPolicy, to target, op *opening, before string) (*Lease, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
		defer cancel()
		_ = op.live.remove(ctx)
		return nil, errMapperClosed
	}
	l := newLease(m, policy, to, op)
	m.leases[l] = struct{}{}
	first := m.cfg.Watch && !m.watching
	m.watching = m.watching || first
	m.mu.Unlock()
	l.start()
	if first {
		m.g.Go("portmap.watch", func(ctx context.Context) { m.watch(ctx, before) })
	}
	m.leasesChanged()
	return l, nil
}

func (m *Mapper) forget(l *Lease) {
	m.mu.Lock()
	delete(m.leases, l)
	m.mu.Unlock()
	m.leasesChanged()
}

func (m *Mapper) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

// ctxErr maps the end of a Map's context to the error Map returns.
func (m *Mapper) ctxErr(ctx context.Context) error {
	if m.g.Context().Err() != nil {
		return errMapperClosed
	}
	return fmt.Errorf("portmapper: %w", context.Cause(ctx))
}
