package natprobe

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/ratelimit"
	"github.com/djylb/holepunch/protocol"
)

// panicLogInterval rate-limits the log line of recovered panics.
const panicLogInterval = time.Second

type serverState uint8

const (
	stateNew serverState = iota
	stateStarting
	stateStarted
	stateClosed
)

// Server is the natprobe observer: listeners, extra and alt pools, readers.
type Server struct {
	cfg ServerConfig
	reg *Registry
	src *ratelimit.Prefixes

	started   chan struct{} // closed after Start has finished using the sockets
	baseGroup int
	mu        sync.Mutex
	state     serverState
	g         *life.Group
	listeners []*listener
	readers   []*readerStats
	altPools  [2]*pool // by family index
	live      []bool   // by config group: started (an optional group may not)
	skipped   int      // optional groups not started

	deadListeners atomic.Int64
	serverPanics  atomic.Uint64 // panics outside the readers: sandwich sinks run by AttachSandwichSink
	lastPanicLog  atomic.Int64
	wildcard      atomic.Bool

	closeOnce sync.Once
	closeErr  error
}

// NewServer validates cfg and returns a server that is not bound yet.
func NewServer(cfg ServerConfig) (*Server, error) {
	var base netip.AddrPort
	if cfg.Base != nil {
		if life.IsNil(cfg.Base) {
			return nil, errors.New("natprobe: nil Base")
		}
		if err := life.Safe("natprobe/base.LocalAddr", func() { base = netaddr.Unmap(netaddr.AddrPortOf(cfg.Base.LocalAddr())) }); err != nil {
			return nil, err
		}
		if !base.IsValid() || base.Port() == 0 || (cfg.BasePort != 0 && cfg.BasePort != int(base.Port())) {
			return nil, errors.New("natprobe: Base is unbound or its port differs from BasePort")
		}
		cfg.BasePort = int(base.Port())
	}
	cfg, err := normalize(cfg)
	if err != nil {
		return nil, err
	}
	gi := -1
	if base.IsValid() {
		gi = slices.IndexFunc(cfg.Groups, func(g ObserverGroup) bool { return !g.Optional && !g.Alt })
		if gi < 0 || cfg.Groups[gi].Bind != base.Addr() {
			return nil, errors.New("natprobe: Base does not match the first required ordinary group")
		}
	}
	return &Server{cfg: cfg, baseGroup: gi, reg: cfg.Registry, src: ratelimit.NewPrefixes(cfg.SourceRate, cfg.SourceTableSize)}, nil
}

// Start binds every listener and every extra and alt pool socket
// synchronously, so that a port conflict is returned here, where a caller's
// start-up check needs it, starts the readers and returns. A configured group
// that cannot be bound is an error, unless it is Optional: that group is
// closed, logged and counted (ServerStats.SkippedGroups), and the others
// start, at least one non-alt group among them. On failure everything opened
// is closed by the same path as Close, and the server stays closed.
func (s *Server) Start() (err error) {
	if s == nil {
		return errors.New("natprobe: nil server")
	}
	s.mu.Lock()
	switch s.state {
	case stateNew: // the only state Start proceeds from
	case stateStarting, stateStarted:
		s.mu.Unlock()
		return errors.New("natprobe: server already started")
	case stateClosed:
		s.mu.Unlock()
		return fmt.Errorf("natprobe: server closed: %w", net.ErrClosed)
	}
	s.state = stateStarting
	s.started = make(chan struct{})
	g := life.New(context.Background())
	s.g = g
	s.mu.Unlock()

	defer func() {
		s.cfg.Listen = nil // the startup callback may retain a startup context
		close(s.started)
		if err != nil {
			err = errors.Join(err, s.Close())
		}
	}()
	var ls []*listener
	var alt [2]*pool
	var live []bool
	// Binding may inspect errors returned by injected sockets, including
	// the error's own Is and Error methods. Unwind the entire transaction.
	if pe := life.Safe("natprobe/bind", func() { ls, alt, live, err = s.bind(g) }); pe != nil {
		return pe
	}
	if err != nil {
		return err
	}
	readers := make([]*readerStats, len(ls)*s.cfg.ReadersPerListener)
	for i := range readers {
		readers[i] = &readerStats{}
	}
	s.mu.Lock()
	if s.state != stateStarting {
		s.mu.Unlock()
		return fmt.Errorf("natprobe: server closed: %w", net.ErrClosed)
	}
	s.state, s.listeners, s.altPools, s.readers, s.live = stateStarted, ls, alt, readers, live
	for _, ok := range live {
		if !ok {
			s.skipped++
		}
	}
	s.mu.Unlock()

	for i, l := range ls {
		for k := range s.cfg.ReadersPerListener {
			st := readers[i*s.cfg.ReadersPerListener+k]
			g.Go(fmt.Sprintf("natprobe/read[%d/%s/%d]", l.id, l.fam, k), func(ctx context.Context) { s.readLoop(ctx, l, st) })
		}
	}
	if s.cfg.Listen == nil {
		s.checkWildcard(ls)
	}
	return nil
}

// checkWildcard flags the wildcard groups that cannot reply from the probed
// address (no destination reports on this system) on a host with several
// global addresses of their family; the server still starts, since virtual
// container bridge interfaces trigger the check too.
func (s *Server) checkWildcard(ls []*listener) {
	var blind []ObserverGroup
	for _, l := range ls {
		if g := s.cfg.Groups[l.group]; g.Bind.IsUnspecified() && l.msg == nil {
			blind = append(blind, g)
		}
	}
	if len(blind) == 0 {
		return
	}
	prefixes, err := interfacePrefixes()
	if err != nil {
		return
	}
	for _, fam := range wildcardFamilies(blind, prefixes) {
		s.wildcard.Store(true)
		s.log(slog.LevelWarn, "natprobe: wildcard_multi_ip: bind each IP explicitly", "family", string(fam))
	}
}

// Close closes every socket, which ends the readers, joins them and clears the
// deadline of the borrowed Base before returning it to its owner. It is
// idempotent and safe for concurrent use: every call returns the result of
// the first, the first error from closing a socket other than
// net.ErrClosed. The Registry is not touched.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		g, started := s.g, s.started
		s.state = stateClosed
		s.mu.Unlock()
		if g == nil {
			return
		}
		<-started
		err := g.Close(-1)
		if s.cfg.Base != nil {
			err = errors.Join(err, baseDeadline(s.cfg.Base, time.Time{}))
		}
		s.closeErr = err
	})
	return s.closeErr
}

// AttachShared adds a demultiplexed socket to the first main group of f.
// The server owns pc on success. Each family takes its own view of a
// dual-stack listener. A closed view leaves the dedicated ports running.
func (s *Server) AttachShared(f protocol.Family, pc net.PacketConn) bool {
	local := netaddr.Unmap(netaddr.AddrPortOf(pc.LocalAddr()))
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.SharedPort || s.state != stateStarted {
		return false
	}
	var base *listener
	for _, l := range s.listeners {
		if l.fam != f || l.alt || l.dead.Load() {
			continue
		}
		if l.pi == 0 || l.port == local.Port() {
			return false
		}
		if base == nil {
			base = l
		}
	}
	if base == nil || local.Port() == 0 {
		return false
	}
	l := &listener{local: local, raw: pc, conn: adaptConn(pc), fam: f, advs: base.advs, pool: base.pool,
		port: local.Port(), id: base.og * portsPerGroup, og: base.og, slots: base.slots, group: base.group, flags: base.flags}
	st := &readerStats{}
	s.listeners = append(s.listeners, l)
	s.readers = append(s.readers, st)
	s.g.Own("natprobe/shared", pc)
	s.g.Go("natprobe/shared", func(ctx context.Context) {
		defer l.dead.Store(true)
		s.readLoop(ctx, l, st)
	})
	return true
}

// Observers returns the observers of family f for punch_start.probe: one
// per address of Advertise and port of each live listener, ordered by id.
func (s *Server) Observers(f protocol.Family) []protocol.ObserverSpec { return s.observersAt(f, nil) }

// observersAt is Observers with the free address slots of the groups
// filled from at. An address is announced once per family: a group's
// Advertise first, then each address of at in the first group with a free
// slot. The same address in two observer groups would tell the classifier
// two server IPs where there is one.
func (s *Server) observersAt(f protocol.Family, at []netip.Addr) []protocol.ObserverSpec {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateStarted {
		return nil
	}
	slots := map[uint8][]netip.Addr{} // config group -> its slots' addresses
	var used []netip.Addr
	for gi, g := range s.cfg.Groups {
		if protocol.FamilyOf(g.Bind) == f && s.live[gi] {
			slots[uint8(gi)] = slices.Clone(g.Advertise)
			used = append(used, g.Advertise...)
		}
	}
	for _, a := range at {
		a = a.Unmap().WithZone("")
		if protocol.FamilyOf(a) != f || a.IsUnspecified() || a.IsMulticast() || slices.Contains(used, a) {
			continue
		}
		for gi, g := range s.cfg.Groups {
			if l := slots[uint8(gi)]; protocol.FamilyOf(g.Bind) == f && s.live[gi] && !g.Alt && len(l) < g.Slots {
				slots[uint8(gi)] = append(l, a)
				used = append(used, a)
				break
			}
		}
	}
	var out []protocol.ObserverSpec
	for _, l := range s.listeners {
		if l.fam != f || l.dead.Load() {
			continue
		}
		for k, a := range slots[l.group] {
			og := int(l.og) + k
			out = append(out, protocol.ObserverSpec{ID: uint8(og*portsPerGroup + int(l.pi)), Addr: netip.AddrPortFrom(a, l.port),
				Group: uint8(og), Alt: l.alt})
		}
	}
	slices.SortFunc(out, func(a, b protocol.ObserverSpec) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// Bound returns the actual local addresses of all live observer listeners.
// Extra-reply sockets do not receive probes and are omitted.
func (s *Server) Bound() []netip.AddrPort {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateStarted {
		return nil
	}
	var out []netip.AddrPort
	for _, l := range s.listeners {
		if !l.dead.Load() {
			out = append(out, l.local)
		}
	}
	return out
}

// ProbeSpec describes the live observers of both families with their
// Advertise addresses, their extra-reply setting and the second-socket
// probe used to measure port allocation.
//
// A ProbeSpec holds at most 16 observers in all, while a server may have 16
// of each family: a server with more keeps at least 8 of each family that
// has them and gives the rest to the other family, and within a family keeps
// its first main group's observers, then its alt observer, then its other
// groups'.
//
// Call it after Start; before Start, and after Close, the spec has no
// observers.
func (s *Server) ProbeSpec() protocol.ProbeSpec { return s.ProbeSpecAt() }

// ProbeSpecAt is ProbeSpec with the free address slots of the groups
// (ObserverGroup.Slots) announced at addrs, in order, each at its
// observer's ports: the addresses a session's clients reach this server at
// that are known only now — the current address of a host whose public
// address changes, the address a client says it connected to, a DDNS name's
// address. Each address goes to the first group of its family with a free
// slot; one of another family, one already announced, or one beyond the free
// slots is left out. When the spec outgrows its 16 observers the groups'
// first slots are kept first, so list the address that matters most first,
// in a group's Advertise or at the front of addrs.
func (s *Server) ProbeSpecAt(addrs ...netip.Addr) protocol.ProbeSpec {
	spec := protocol.ProbeSpec{V: protocol.ProbeSpecVersion, SecondSocket: true}
	if s == nil {
		return spec
	}
	spec.ExtraReply = !s.cfg.NoExtraReply
	spec.Observers = specObservers(s.observersAt(protocol.FamilyUDP4, addrs), s.observersAt(protocol.FamilyUDP6, addrs))
	return spec
}

// AppendObservers fills spare observer slots without displacing any shared
// observer. Candidates are considered in order and an entire address group
// must fit the remaining wire budget.
func (s *Server) AppendObservers(base []protocol.ObserverSpec, shared, candidates []netip.Addr) []protocol.ObserverSpec {
	if len(candidates) == 0 || len(base) >= protocol.MaxObservers {
		return base
	}
	addrs := append(slices.Clone(shared), candidates...)
	available := append(s.observersAt(protocol.FamilyUDP4, addrs), s.observersAt(protocol.FamilyUDP6, addrs)...)
	out := slices.Clone(base)
	for _, a := range candidates {
		if slices.ContainsFunc(out, func(o protocol.ObserverSpec) bool { return o.Addr.Addr() == a }) {
			continue
		}
		var group []protocol.ObserverSpec
		for _, o := range available {
			if o.Addr.Addr() == a {
				group = append(group, o)
			}
		}
		if len(out)+len(group) <= protocol.MaxObservers {
			out = append(out, group...)
		}
	}
	return out
}

// specObservers joins the two families' observers within protocol.MaxObservers
// (ProbeSpec).
func specObservers(v4, v6 []protocol.ObserverSpec) []protocol.ObserverSpec {
	n4 := min(len(v4), max(protocol.MaxObservers/2, protocol.MaxObservers-len(v6)))
	n6 := min(len(v6), protocol.MaxObservers-n4)
	return append(pickObservers(v4, n4), pickObservers(v6, n6)...)
}

// pickObservers keeps n of one family's observers, ordered by id: the first
// main group's, then the alt observer, then the other groups' in id order.
func pickObservers(obs []protocol.ObserverSpec, n int) []protocol.ObserverSpec {
	if len(obs) <= n {
		return slices.Clone(obs)
	}
	first := -1
	for _, o := range obs {
		if !o.Alt && (first < 0 || int(o.Group) < first) {
			first = int(o.Group)
		}
	}
	rank := func(o protocol.ObserverSpec) int {
		switch {
		case !o.Alt && int(o.Group) == first:
			return 0
		case o.Alt:
			return 1
		}
		return 2
	}
	kept := slices.Clone(obs)
	slices.SortStableFunc(kept, func(a, b protocol.ObserverSpec) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.ID, b.ID))
	})
	kept = kept[:n]
	slices.SortFunc(kept, func(a, b protocol.ObserverSpec) int { return cmp.Compare(a.ID, b.ID) })
	return kept
}

// Stats returns a snapshot of the counters.
func (s *Server) Stats() ServerStats {
	if s == nil {
		return ServerStats{}
	}
	s.mu.Lock()
	readers, skipped := s.readers, s.skipped
	s.mu.Unlock()
	st := ServerStats{SkippedGroups: skipped}
	for _, r := range readers {
		r.addTo(&st)
	}
	// Sink panics recovered on the coordinator's goroutine are counted once,
	// by the first Server of the Registry that reads its Stats.
	s.serverPanics.Add(s.reg.sinkPanics.Swap(0))
	st.Panics += s.serverPanics.Load()
	st.DeadListeners = int(s.deadListeners.Load())
	st.WildcardMultiIP = s.wildcard.Load()
	return st
}

// markDead stops a listener after a reader-loop panic: it leaves Observers,
// its socket is closed (its other readers end, and clients get ICMP rather
// than a black hole), and the rest of the server keeps running.
func (s *Server) markDead(l *listener) {
	if !l.dead.CompareAndSwap(false, true) {
		return
	}
	s.deadListeners.Add(1)
	_ = life.Safe("natprobe/close-listener", func() { _ = l.raw.Close() })
	s.log(slog.LevelError, "natprobe: listener stopped after a panic", "observer", int(l.id), "family", string(l.fam))
}

// logPanic logs a recovered panic at most once per second. The text of a
// PanicError carries no stack.
func (s *Server) logPanic(err error) {
	if s.cfg.Logger == nil {
		return
	}
	var now int64
	if pe := life.Safe("natprobe/log.clock", func() { now = s.reg.now().UnixNano() }); pe != nil {
		return
	}
	last := s.lastPanicLog.Load()
	if now-last < int64(panicLogInterval) || !s.lastPanicLog.CompareAndSwap(last, now) {
		return
	}
	s.log(slog.LevelError, "natprobe: recovered panic", "err", err.Error())
}

// log calls the caller's Logger, whose handler is user code.
func (s *Server) log(level slog.Level, msg string, args ...any) {
	if s.cfg.Logger == nil {
		return
	}
	if life.Safe("natprobe/log", func() { s.cfg.Logger.Log(context.Background(), level, msg, args...) }) != nil {
		s.serverPanics.Add(1)
	}
}
