package portkeep

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
)

const (
	maxLinks    = 2 // observers in use at a time
	retryFirst  = time.Second
	retryMax    = time.Minute
	routerRetry = 5 * time.Minute
	closeJoin   = 5 * time.Second
)

var (
	errAddressChanged = errors.New("portkeep: the local address changed")
	errStarting       = errors.New("portkeep: no observer has answered yet")
)

// socket is one bound port: the TCP or UDP half of the package.
type socket interface {
	local() netip.AddrPort
	// connect opens a way to an observer from the port.
	connect(ctx context.Context, remote netip.AddrPort) (link, error)
	// run handles what arrives until the socket breaks or ctx ends.
	run(ctx context.Context) error
	close()
}

// link is a connection or flow to one observer. One goroutine uses it; only
// poke may be called from others.
type link interface {
	// ask returns the outside address the observer sees.
	ask(ctx context.Context) (netip.AddrPort, error)
	// idle waits for d, or until poke, and fails when the link is lost.
	idle(ctx context.Context, d time.Duration) error
	poke()
	close()
}

// answer is what the observer of one link last said.
type answer struct {
	link     link // to poke; nil without a link
	observer string
	server   netip.Addr
	outside  netip.AddrPort // zero until it answered
	doubted  bool           // the other link said otherwise since: it is asked again
}

// keeper keeps one port: a socket, up to two observed ways out of it, the
// router's opening and the checks. It is the only writer of the state.
type keeper struct {
	cfg      Config
	network  string // "tcp" or "udp"
	g        *life.Group
	open     func(ctx context.Context, local netip.AddrPort) (socket, error)
	contacts contacts
	check    chan struct{} // holds a token when Outside changed

	mu      sync.Mutex // guards the fields below; a leaf
	state   State
	changed chan struct{} // closed when state changes
	links   [maxLinks]answer
	cursor  int // the observer to try next
	pending *probe
	past    *probe // the one before, until the next
	replies map[netip.Addr]reply
	epoch   uint64 // counts the changes that make a verdict void

	claim portmapper.Claim // until it is used; only keepRouter's, one of which runs at a time
}

func newKeeper(cfg Config, network string) *keeper {
	return &keeper{
		cfg: cfg, network: network, g: life.New(context.Background()),
		check: make(chan struct{}, 1), changed: make(chan struct{}), state: State{Err: errStarting},
		replies: make(map[netip.Addr]reply), claim: cfg.Request.Claim,
	}
}

// start binds the port within ctx and keeps it in the background.
func (k *keeper) start(ctx context.Context) error {
	s, err := k.bind(ctx)
	if err != nil {
		return err
	}
	k.g.Go("portkeep", func(ctx context.Context) { k.run(ctx, s) })
	return nil
}

// State returns the current state and a channel that is closed when it
// changes. Call State again then.
func (k *keeper) State() (state State, changed <-chan struct{}) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.state, k.changed
}

// stop ends everything and waits for it.
func (k *keeper) stop() error {
	err := k.g.Close(closeJoin)
	if n := k.g.Stats().Leaked; n > 0 && err == nil {
		err = fmt.Errorf("portkeep: close: %d goroutines still running", n)
	}
	k.update(func(s *State) {
		*s = State{Local: s.Local, Generation: s.Generation, Err: net.ErrClosed}
	})
	return err
}

// update changes the state and tells about it.
func (k *keeper) update(change func(s *State)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.updateLocked(change)
}

// updateLocked is update with k.mu held. A verdict is about one outside
// address and one opening in the router: a change of either makes it void
// and calls for a check. A change of Outside also starts a new generation.
func (k *keeper) updateLocked(change func(s *State)) {
	next := k.state
	change(&next)
	if next.Outside != k.state.Outside {
		next.Generation = k.state.Generation + 1
	}
	if next.Outside != k.state.Outside || next.Router.External != k.state.Router.External {
		k.epoch++
		next.Reachable, next.Checked, next.CheckErr = protocol.TriUnknown, time.Time{}, nil
		select {
		case k.check <- struct{}{}:
		default:
		}
	}
	same := next.same(&k.state)
	k.state = next
	if !same {
		close(k.changed)
		k.changed = make(chan struct{})
	}
}

// bind opens the socket on the address to use now. The port, once chosen,
// stays the same.
func (k *keeper) bind(ctx context.Context) (socket, error) {
	ctx, cancel := context.WithTimeout(ctx, k.cfg.Timeout)
	defer cancel()
	ip, err := k.cfg.outbound(ctx)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	port := k.state.Local.Port()
	k.mu.Unlock()
	if port == 0 {
		port = k.cfg.Local.Port()
	}
	s, err := k.open(ctx, netip.AddrPortFrom(ip, port))
	if err != nil {
		return nil, err
	}
	k.update(func(st *State) { st.Local = s.local() })
	return s, nil
}

// run keeps the port, on a new socket whenever the local address changed or
// the socket broke.
func (k *keeper) run(ctx context.Context, s socket) {
	for retry := (backoff{}); ; {
		began := time.Now()
		err := k.keep(ctx, s)
		if time.Since(began) > retryMax {
			retry = backoff{}
		}
		for s = nil; s == nil; {
			k.update(func(st *State) {
				k.links = [maxLinks]answer{}
				*st = State{Local: st.Local, Generation: st.Generation, Err: err}
			})
			if !retry.wait(ctx) {
				return
			}
			s, err = k.bind(ctx)
		}
	}
}

// keep uses one socket until it breaks, its address changes or ctx ends, and
// leaves nothing of it behind.
func (k *keeper) keep(ctx context.Context, s socket) error {
	g := life.New(ctx)
	mapped := make(chan struct{})
	g.Go("portkeep.socket", func(ctx context.Context) { g.Fail(s.run(ctx)) })
	g.Go("portkeep.router", func(ctx context.Context) { k.keepRouter(ctx, s.local(), mapped) })
	if k.cfg.Local.Addr().IsUnspecified() {
		g.Go("portkeep.address", func(ctx context.Context) { g.Fail(k.watchAddress(ctx, s.local().Addr())) })
	}
	for slot := range min(maxLinks, len(k.cfg.Observers)) {
		g.Go("portkeep.link", func(ctx context.Context) {
			select {
			case <-mapped: // the way out shares the router's mapping
				k.keepLink(ctx, s, slot)
			case <-ctx.Done():
			}
		})
	}
	if len(k.cfg.Checkers) > 0 {
		g.Go("portkeep.check", func(ctx context.Context) { k.keepChecked(ctx, s.local().Addr()) })
	}
	<-g.Context().Done()
	err := context.Cause(g.Context())
	s.close()
	_ = g.Close(-1)
	return err
}

// watchAddress returns once the host's outbound address is another one.
func (k *keeper) watchAddress(ctx context.Context, bound netip.Addr) error {
	for sleep(ctx, k.cfg.Interval) {
		lctx, cancel := context.WithTimeout(ctx, k.cfg.Timeout)
		now, err := k.cfg.outbound(lctx)
		cancel()
		if err == nil && now != bound {
			return errAddressChanged
		}
	}
	return ctx.Err()
}

// keepRouter holds the opening in the router. It closes ready after the
// first attempt.
func (k *keeper) keepRouter(ctx context.Context, local netip.AddrPort, ready chan<- struct{}) {
	first := sync.OnceFunc(func() { close(ready) })
	defer first()
	// Nothing translates or forwards for a loopback address or a public IPv4
	// one.
	if ip := local.Addr(); k.cfg.Mapper == nil || ip.IsLoopback() || ip.Is4() && netaddr.Public(ip) {
		return
	}
	req := k.cfg.Request
	req.Network, req.Internal = k.network, local
	for {
		began := time.Now()
		req.Claim = k.claim
		lease, err := k.cfg.Mapper.Open(ctx, req)
		if err != nil {
			k.setRouter(protocol.PortMappingInfo{}, portmapper.Claim{}, err)
			first()
		} else {
			k.claim = portmapper.Claim{}
			k.holdLease(ctx, lease, first)
		}
		if ctx.Err() != nil || time.Since(began) < routerRetry && !sleep(ctx, routerRetry) {
			return
		}
	}
}

// holdLease reports what becomes of the lease until it is lost or ctx ends,
// and closes it. A lost one is not waited for: the Lease keeps asking the
// gateway it came from, and there may be another one now.
func (k *keeper) holdLease(ctx context.Context, lease *portmapper.Lease, reported func()) {
	defer func() { _ = lease.Close() }()
	for {
		info, changed := lease.Info()
		if !info.External.IsValid() {
			k.setRouter(protocol.PortMappingInfo{}, portmapper.Claim{}, errors.New("portkeep: the router's opening ran out"))
			return
		}
		k.setRouter(info, lease.Claim(), nil)
		reported()
		select {
		case <-changed:
		case <-ctx.Done():
			return
		}
	}
}

func (k *keeper) setRouter(info protocol.PortMappingInfo, claim portmapper.Claim, err error) {
	k.update(func(s *State) {
		s.Router, s.Claim, s.RouterErr = info, claim, err
		s.Outside = outside(s)
	})
}

// outside is where a stranger would connect to: the observed address, with
// the router's external port when that very address is the router's.
func outside(s *State) netip.AddrPort {
	if s.Observed.IsValid() && s.Router.External.Addr() == s.Observed.Addr() {
		return s.Router.External
	}
	return s.Observed
}

// keepLink keeps one way out through one observer after another.
func (k *keeper) keepLink(ctx context.Context, s socket, slot int) {
	for retry := (backoff{}); ; {
		observer, ok := k.nextObserver(slot)
		if ok {
			began := time.Now()
			err := k.useObserver(ctx, s, slot, observer)
			if ctx.Err() != nil {
				return
			}
			k.lost(slot, fmt.Errorf("portkeep: observer %s: %w", observer, err))
			if time.Since(began) >= k.cfg.Interval {
				retry = backoff{} // it did hold for a while
			}
		}
		if !retry.wait(ctx) {
			return
		}
	}
}

// nextObserver takes the next observer the other link does not use.
func (k *keeper) nextObserver(slot int) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for range k.cfg.Observers {
		o := k.cfg.Observers[k.cursor%len(k.cfg.Observers)]
		k.cursor++
		if k.links[1-slot].observer != o {
			k.links[slot] = answer{observer: o}
			return o, true
		}
	}
	return "", false
}

func (k *keeper) useObserver(ctx context.Context, s socket, slot int, observer string) error {
	tctx, cancel := context.WithTimeout(ctx, k.cfg.Timeout)
	defer cancel()
	remote, err := k.cfg.resolve(tctx, observer, s.local().Addr())
	if err != nil {
		return err
	}
	k.contacts.add(remote.Addr())
	l, err := s.connect(tctx, remote)
	if err != nil {
		return err
	}
	defer l.close()
	k.mu.Lock()
	k.links[slot].link, k.links[slot].server = l, remote.Addr()
	k.mu.Unlock()
	for {
		actx, cancel := context.WithTimeout(ctx, k.cfg.Timeout)
		out, err := l.ask(actx)
		cancel()
		if err != nil {
			return err
		}
		k.contacts.add(remote.Addr()) // the NAT's memory of it starts anew
		k.seen(slot, netaddr.Canon(out))
		if err := l.idle(ctx, k.cfg.Interval); err != nil {
			return err
		}
	}
}

// seen records what the observer of a link said.
func (k *keeper) seen(slot int, out netip.AddrPort) {
	k.mu.Lock()
	a, other := &k.links[slot], &k.links[1-slot]
	// A new answer that differs from the other one's: either the address
	// depends on the destination, or it changed and the other answer is out
	// of date. Asking the other one again tells. Its answer is then compared
	// with one just as fresh, so this ends there.
	if out != a.outside && !a.doubted && other.outside.IsValid() && other.outside != out {
		other.doubted = true
		defer other.link.poke()
	}
	defer k.mu.Unlock()
	a.outside, a.doubted = out, false
	k.updateLocked(func(s *State) {
		k.settleLocked(s)
		if s.Observed == out {
			s.Confirmed = time.Now()
		}
	})
}

// confirm has the observers asked at once and reports whether one of them
// still sees the outside address that the check of epoch was about.
func (k *keeper) confirm(ctx context.Context, epoch uint64) bool {
	now := time.Now()
	k.mu.Lock()
	links := k.links
	k.mu.Unlock()
	for _, a := range links {
		if a.link != nil {
			a.link.poke()
		}
	}
	if !sleep(ctx, k.cfg.Timeout+time.Second) {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.epoch == epoch && k.state.Confirmed.After(now)
}

// lost records that a link is gone.
func (k *keeper) lost(slot int, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.links[slot] = answer{}
	k.updateLocked(func(s *State) {
		k.settleLocked(s)
		if !s.Outside.IsValid() {
			s.Err = err
		}
	})
}

// settleLocked derives the outside address from the answers. The address in
// use stays while an observer still sees it, or is being asked whether it
// does.
func (k *keeper) settleLocked(s *State) {
	var first *answer
	for i := range k.links {
		if a := &k.links[i]; a.outside.IsValid() && (first == nil || a.outside == s.Observed) {
			first = a
		}
	}
	a, b := &k.links[0], &k.links[1]
	doubted := a.doubted || b.doubted
	both := a.outside.IsValid() && b.outside.IsValid()
	before := s.Observed
	if first == nil {
		s.Observed, s.Other, s.Observer, s.Fixed = netip.AddrPort{}, netip.AddrPort{}, "", protocol.TriUnknown
	} else {
		s.Observed, s.Observer, s.Err = first.outside, first.observer, nil
		switch {
		case doubted:
			s.Other, s.Fixed = netip.AddrPort{}, protocol.TriUnknown
		case both && a.outside != b.outside:
			s.Other, s.Fixed = a.outside, protocol.TriFalse
			if first == a {
				s.Other = b.outside
			}
		case both && a.server != b.server: // one server under two names compares nothing
			s.Other, s.Fixed = netip.AddrPort{}, protocol.TriTrue
		case s.Observed != before:
			s.Other, s.Fixed = netip.AddrPort{}, protocol.TriUnknown
		}
	}
	s.Outside = outside(s)
}

// backoff spaces attempts that fail: the first one follows at once.
type backoff struct{ next time.Duration }

// wait reports false when ctx ended.
func (b *backoff) wait(ctx context.Context) bool {
	d := b.next
	b.next = min(max(2*d, retryFirst), retryMax)
	if d > 0 {
		d += rand.N(d / 4)
	}
	return sleep(ctx, d)
}

// sleep reports false when ctx ended.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}
