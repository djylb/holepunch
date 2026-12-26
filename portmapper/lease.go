package portmapper

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// remover deletes a mapping at the gateway.
type remover interface {
	remove(ctx context.Context) error
}

// liveMapping is a mapping that a lease renews and finally deletes. Its
// methods are only called by the owning lease, never concurrently.
type liveMapping interface {
	remover
	// renew refreshes the mapping and returns its external address and the
	// lifetime the gateway granted now.
	renew(ctx context.Context) (netip.AddrPort, time.Duration, error)
	// sign adds to c what shows that the mapping is this one.
	sign(c *Claim)
}

// Lease is one opening in the gateway. It is renewed until it or its Mapper
// is closed, or until [Lease.Leave]. Its methods are safe for concurrent use.
type Lease struct {
	m       *Mapper
	policy  protocol.PortMappingPolicy
	granted protocol.PortMappingInfo // the first grant, never changed
	to      target                   // as asked for, without a Claim
	op      *opening                 // the renewal goroutine's, and after it Leave's under end or Close's
	expires time.Time                // as op; when the opening ends without a renewal
	kick    chan struct{}            // holds a token when checkAt or away was set
	leaving chan struct{}            // closed when no further renewal is to start

	mu      sync.Mutex
	info    protocol.PortMappingInfo // guarded by mu
	claim   Claim                    // guarded by mu
	hosts   [2]netip.Addr            // guarded by mu; whose word on a restart counts
	changed chan struct{}            // guarded by mu; closed when info or claim changes
	checkAt time.Time                // guarded by mu; when to confirm the opening, zero if not asked to
	away    bool                     // guarded by mu; this host may be in another network, which ends the Lease

	ctx    context.Context // child of the group's context; cancelled when release starts
	cancel context.CancelFunc
	done   chan struct{} // closed when the renewal goroutine has returned

	end      sync.Mutex // held by Leave all along; whoever sets closed or left first decides
	once     sync.Once  // the deletion
	closed   bool       // guarded by end
	left     bool       // guarded by end
	settled  bool       // as op; false while claim may not name what the gateway has
	departed bool       // as op; the renewals ended because of Request.SameGateway
	leaveErr error      // guarded by end; why Leave failed
	err      error      // the result of the deletion
}

func newLease(m *Mapper, policy protocol.PortMappingPolicy, to target, op *opening) *Lease {
	ctx, cancel := context.WithCancel(m.g.Context())
	to.claim = Claim{}
	return &Lease{
		m: m, policy: policy, granted: op.info, to: to, op: op, expires: m.clk.Now().Add(op.lifetime()), settled: true,
		kick: make(chan struct{}, 1), leaving: make(chan struct{}),
		info: op.info, claim: op.claim(), hosts: op.hosts(), changed: make(chan struct{}), ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
}

const (
	// permanentCheck stands for the lifetime of a mapping that has none, a
	// permanent UPnP mapping: it is renewed as well, because a gateway may
	// forget it or get another address.
	permanentCheck = time.Hour
	// checkRetry is the first wait after the opening was lost, or after a
	// check failed that something gave rise to: the gateway may still be
	// starting. It doubles up to what an ordinary failure waits.
	checkRetry = 15 * time.Second
	// vacateTimeout bounds the removal of an opening the host moved away from.
	vacateTimeout = 500 * time.Millisecond
)

// start launches the renewal goroutine.
func (l *Lease) start() {
	if !l.m.g.Go("portmap.renew", func(context.Context) { l.renewLoop() }) {
		close(l.done)
	}
}

// renewLoop refreshes the opening at half its lifetime until release or Leave. A
// failed renewal is retried at a quarter of the lifetime, and sooner at first
// when the opening is lost. A notice of the
// Mapper that the gateway restarted or the host moved brings the next refresh
// forward. A panic stops the renewals and reports the opening as lost; Close
// still deletes it.
func (l *Lease) renewLoop() {
	defer close(l.done)
	lifetime := l.op.lifetime()
	next := l.m.clk.Now().Add(renewAfter(lifetime, true))
	t := timeshim.NewTimerAt(l.m.clk, next)
	defer t.Stop()
	var retry time.Duration // see checkRetry, zero otherwise
	for lost := false; ; {
		select {
		case <-l.ctx.Done():
			return
		case <-l.leaving:
			return
		case <-l.kick:
			if l.isAway() {
				l.endAway()
				return
			}
			if at := l.check(false); !at.IsZero() && at.Before(next) {
				next = at
				t.ResetAt(next)
			}
			continue
		case <-t.C:
		}
		select {
		case <-l.leaving: // at the same time as the timer
			return
		default:
		}
		if l.isAway() {
			l.endAway()
			return
		}
		now := l.m.clk.Now()
		if now.Sub(next) > maxSpread { // the machine slept, and other leases are as late
			next = now.Add(l.m.spread())
			t.ResetAt(next)
			continue
		}
		if !l.check(true).IsZero() {
			retry = max(retry, checkRetry/2)
		}
		var err error
		perr := life.Safe(pointRenew, func() {
			if err = faultinject.Point(pointRenew); err == nil {
				err = l.refresh(lost)
			}
		})
		if perr != nil {
			l.lose()
			return
		}
		if l.to.stay && errors.Is(err, errOtherGateway) {
			l.endAway()
			return
		}
		now = l.m.clk.Now()
		if err == nil {
			lifetime, retry, lost = l.op.lifetime(), 0, false
			l.expires = now.Add(lifetime)
		} else if lost || !now.Before(l.expires) || isTaken(err) || l.op.live == nil {
			lost = true
			retry = max(retry, checkRetry/2)
			l.lose()
		}
		wait := renewAfter(lifetime, err == nil)
		if retry > 0 {
			retry = min(2*retry, wait)
			wait = retry
		}
		next = now.Add(wait)
		if !lost && l.expires.Before(next) {
			next = l.expires // the attempt that failed was a late one
		}
		if at := l.check(false); !at.IsZero() && at.Before(next) {
			next = at
		}
		t.ResetAt(next)
	}
}

// refresh confirms the opening where it is, or makes it anew: when it was
// lost, when this host has another address or gateway now, and when somebody
// else took the external port and another one will do.
func (l *Lease) refresh(lost bool) error {
	to := l.to
	way, gwErr, err := l.m.locate(l.ctx, &to)
	if l.ctx.Err() != nil {
		return l.ctx.Err()
	}
	if l.to.stay {
		if other := l.checkGateway(way, to, gwErr, err); other != nil {
			return other
		}
	}
	moved := err == nil && gwErr == nil && (way != l.op.way || to.addr != l.op.to.addr)
	if !moved && !lost {
		renewErr := l.renew()
		switch {
		case renewErr == nil || isTaken(renewErr) && l.to.exact:
			return renewErr
		case isTaken(renewErr):
		case l.op.info.Method == protocol.PortMapUPnP && upnpCode(renewErr) == 0 && err == nil:
			return l.rediscover(way, to, gwErr, renewErr)
		default:
			return renewErr
		}
	}
	l.settled = false // until adopt: the attempts below also remove openings
	old, claim := l.op, l.Claim()
	left := moved && (to.addr != old.to.addr || way.gw != old.way.gw)
	if left {
		l.vacate(claim)
	}
	next := l.to
	if !next.exact {
		next.external = claim.External.Port()
	}
	if to.external = next.external; claim.fits(way, to) {
		next.claim = claim
	}
	op, err := l.m.obtain(l.ctx, l.policy, next)
	if err != nil {
		if left {
			l.op = &opening{info: old.info, way: way, to: to}
		}
		return err
	}
	l.adopt(op)
	if !left && old.live != nil && old.info.Method == protocol.PortMapUPnP &&
		(op.info.Method != old.info.Method || op.info.External.Port() != old.info.External.Port()) {
		l.m.discard(old.live) // it may be permanent
	}
	return nil
}

// checkGateway reports why a Lease with SameGateway must not ask the gateway
// of now. An address of this host that is new says another network, unless the
// gateway is known to be the same.
func (l *Lease) checkGateway(way route, to target, gwErr, err error) error {
	claim := l.Claim()
	switch {
	case err != nil:
		return err
	case gwErr != nil && claim.Gateway.IsValid():
		return gwErr
	case way.gw != claim.Gateway:
		return errOtherGateway
	}
	same := GatewayID{MAC: claim.GatewayID.MAC}.Same(GatewayID{MAC: l.m.neighbor(way.local, way.gw)})
	if same == protocol.TriFalse || same == protocol.TriUnknown && (way.local != claim.Local || to.addr != claim.Internal.Addr()) {
		return errOtherGateway
	}
	return nil
}

func (l *Lease) adopt(op *opening) {
	l.op, l.settled = op, true
	before := l.Claim().Local
	l.update(op.info, op.claim(), op.hosts())
	if op.way.local != before {
		l.m.leasesChanged()
	}
}

// rediscover renews with the UPnP device's present control URL: many take
// another port when they restart.
func (l *Lease) rediscover(way route, to target, gwErr, renewErr error) error {
	claim := l.Claim()
	to.external, to.claim = claim.External.Port(), claim
	settled := l.settled
	l.settled = false
	op, _, err := l.m.attempt(l.ctx, []protocol.PortMapMethod{protocol.PortMapUPnP}, way, to, gwErr, leaseDuration(l.policy))
	if err != nil || op == nil {
		l.settled = settled && l.ctx.Err() == nil // cut short it may have opened another port
		return renewErr
	}
	l.adopt(op)
	return nil
}

// renew refreshes the mapping in place.
func (l *Lease) renew() error {
	ctx, cancel := context.WithTimeout(l.ctx, l.m.cfg.AttemptTimeout)
	defer cancel()
	external, granted, err := l.op.live.renew(ctx)
	if taken, ok := errors.AsType[*PortTakenError](err); ok && taken.Offered != 0 {
		removeWithin(l.ctx, l.op.live, compensateTimeout)
	}
	if err != nil {
		return err
	}
	l.op.info.External = external
	if granted > 0 {
		l.op.info.Lease = granted
	}
	known := l.op.id.MAC
	l.m.identify(l.op)
	if l.to.stay && known != "" && known != l.op.id.MAC { // the request made it known
		l.op.id.MAC = known
		removeWithin(l.ctx, l.op.live, compensateTimeout)
		return errOtherGateway
	}
	l.adopt(l.op)
	return nil
}

// vacate removes, best effort, the opening of an address or at a gateway that
// is no longer in use.
func (l *Lease) vacate(claim Claim) {
	if l.op.live == nil {
		return
	}
	ctx, cancel := context.WithTimeout(l.ctx, vacateTimeout)
	defer cancel()
	_ = life.Safe("portmap.vacate", func() {
		if l.op.live.remove(ctx) != nil { // the old address may be gone
			_ = l.m.removeClaim(ctx, claim)
		}
	})
}

func isTaken(err error) bool {
	_, ok := errors.AsType[*PortTakenError](err)
	return ok
}

// checkBy asks the lease to confirm its opening at the time at.
func (l *Lease) checkBy(at time.Time) {
	l.mu.Lock()
	if l.checkAt.IsZero() || at.Before(l.checkAt) {
		l.checkAt = at
	}
	l.mu.Unlock()
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

// depart ends the renewals of a Lease with SameGateway.
func (l *Lease) depart() {
	l.mu.Lock()
	l.away = true
	l.mu.Unlock()
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

func (l *Lease) isAway() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.away
}

// endAway notes why the renewal goroutine ends.
func (l *Lease) endAway() {
	l.departed = true
	l.lose()
}

// Done is closed when nobody renews the opening any more: after Close, Leave
// or the end that Request.SameGateway brings. The Lease still has to be closed
// or left then.
func (l *Lease) Done() <-chan struct{} { return l.done }

// check returns when the opening is to be confirmed, zero for no such wish.
// With take the refresh that follows grants the wish.
func (l *Lease) check(take bool) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	at := l.checkAt
	if take {
		l.checkAt = time.Time{}
	}
	return at
}

// Info returns the opening as the gateway last granted it and a channel that
// is closed when that or the [Lease.Claim] changes. External is the zero
// value while the opening is lost: its lifetime ran out without a renewal,
// somebody else has the port, or this host moved and has none at its new
// place yet. The Lease keeps trying with every method the Request allows, so
// that Method can change too, and a later success restores it. Internal
// follows this host's address when the Request left it unspecified. The
// channel is never closed without a change, not even by Close. A permanent
// UPnP mapping, one with Lease zero, is asked for again every half hour and
// counts as lost after an hour without success.
func (l *Lease) Info() (info protocol.PortMappingInfo, changed <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.info, l.changed
}

// Claim returns what a later run needs to take the opening over, or to remove
// it, if this one ends without closing the Lease. It can change whenever Info
// tells of a change. Store it then, as JSON for example. A run that ends on
// purpose gets the final one from [Lease.Leave].
func (l *Lease) Claim() Claim {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.claim
}

// update records the opening as it is now.
func (l *Lease) update(info protocol.PortMappingInfo, claim Claim, hosts [2]netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	same := info == l.info && claim == l.claim
	l.info, l.claim, l.hosts = info, claim, hosts
	if !same {
		close(l.changed)
		l.changed = make(chan struct{})
	}
}

// lose records that there is no opening. The Claim stays, as the gateway may
// still have something left of it.
func (l *Lease) lose() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.info.External.IsValid() {
		l.info.External = netip.AddrPort{}
		close(l.changed)
		l.changed = make(chan struct{})
	}
}

// renewAfter is the delay before the next renewal of a mapping with the
// given lifetime: half of it after a success, a quarter after a failure, and
// never less than a second.
func renewAfter(lifetime time.Duration, ok bool) time.Duration {
	d := lifetime / 2
	if !ok {
		d = lifetime / 4
	}
	return max(d, time.Second)
}

// Close stops the renewals and then deletes the opening at the gateway. It
// is idempotent, returns within 2 s, and every call returns the result of
// the first. After a successful [Lease.Leave], or the end that
// Request.SameGateway brings, it asks nothing and returns nil.
func (l *Lease) Close() error { return l.releaseBy(time.Now().Add(releaseTimeout)) }

// releaseBy is Close with an explicit deadline. It is idempotent and safe
// for concurrent use; every call returns the result of the first.
func (l *Lease) releaseBy(deadline time.Time) error {
	l.cancel() // a Leave that waits for an answer gives up
	l.end.Lock()
	left := l.left
	l.closed = !left
	l.end.Unlock()
	if left {
		return nil
	}
	l.once.Do(func() {
		if perr := life.Safe("portmap.release", func() { l.err = l.stopAndDelete(deadline) }); perr != nil {
			l.err = perr
		}
		l.m.forget(l)
	})
	return l.err
}

// Leave ends the Lease and leaves the opening at the gateway, for a program
// that restarts on purpose: the next run takes it over with the returned
// Claim in Request.Claim. Nobody renews the opening until then, so it ends
// when its lifetime runs out, at the latest Info's Lease from now and usually
// after half of that; a permanent UPnP mapping stays until it is removed.
//
// Leave starts no request. It waits up to a second for a renewal that is under
// way, so that the Claim has its outcome, and returns within 2 s. Then nothing
// of the Lease runs any more, and closing it or the Mapper does not touch the
// opening. The Claim names the opening as the gateway last confirmed it. If a
// renewal went unanswered, a gateway that restarted meanwhile may have it
// under another external port; Open with the Claim finds that out.
//
// Leave fails, with the zero Claim, when there is no opening to name: it is
// lost or its lifetime is over, or its replacement, as after a move of this
// host, failed or did not finish in time. The renewals have stopped then too,
// but the Lease still has to be closed, by Close or with the Mapper, which
// deletes what may be left. After Close the error wraps net.ErrClosed.
//
// Of concurrent calls of Leave and Close, or Mapper.Close, one comes first and
// decides whether the opening stays; Leave tells which by its error. Further
// calls of Leave return the result of the first until the Lease is closed.
func (l *Lease) Leave() (Claim, error) { return l.leaveWithin(releaseTimeout/2, releaseTimeout/2) }

// leaveWithin is Leave with explicit bounds: answer for the refresh under way
// to end by itself, and stop for it to end after its cancellation.
func (l *Lease) leaveWithin(answer, stop time.Duration) (Claim, error) {
	l.end.Lock()
	defer l.end.Unlock()
	switch {
	case l.left:
		return l.Claim(), nil
	case l.closed:
		return Claim{}, errLeaseClosed
	case l.leaveErr != nil:
		return Claim{}, l.leaveErr
	}
	if l.leaveErr = l.stopAndKeep(answer, stop); l.leaveErr != nil {
		return Claim{}, l.leaveErr
	}
	l.left = true
	l.m.forget(l)
	return l.Claim(), nil
}

// stopAndKeep joins the renewal goroutine and reports why the Claim does not
// name an opening, if so.
func (l *Lease) stopAndKeep(answer, stop time.Duration) error {
	close(l.leaving)
	t := time.NewTimer(answer)
	defer t.Stop()
	select {
	case <-l.done:
	case <-l.ctx.Done(): // Close, or the Mapper's
	case <-t.C:
	}
	l.cancel()
	t.Reset(stop)
	select {
	case <-l.done:
	case <-t.C:
		return errRenewStuck
	}
	if info, _ := l.Info(); !l.settled || !info.External.IsValid() && !l.departed || !l.m.clk.Now().Before(l.expires) {
		return errNoOpening
	}
	return nil
}

func (l *Lease) stopAndDelete(deadline time.Time) error {
	l.cancel()
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	// Wait for the renewal goroutine, so that no renewal reaches the gateway
	// after the delete and re-creates the mapping. It returns as soon as its
	// request in flight sees the cancellation.
	select {
	case <-l.done:
	case <-ctx.Done():
		return errRenewStuck
	}
	if l.op.live == nil || l.departed || l.isAway() {
		return nil // or it would ask in another network
	}
	return l.op.live.remove(ctx)
}
