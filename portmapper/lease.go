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
// is closed. Its methods are safe for concurrent use.
type Lease struct {
	m       *Mapper
	live    liveMapping
	granted protocol.PortMappingInfo // the first grant, never changed

	mu      sync.Mutex
	info    protocol.PortMappingInfo // guarded by mu
	claim   Claim                    // guarded by mu
	changed chan struct{}            // guarded by mu; closed when info changes

	ctx    context.Context // child of the group's context; cancelled when release starts
	cancel context.CancelFunc
	done   chan struct{} // closed when the renewal goroutine has returned

	once sync.Once
	err  error
}

func newLease(m *Mapper, op *opening) *Lease {
	ctx, cancel := context.WithCancel(m.g.Context())
	return &Lease{m: m, live: op.live, granted: op.info, info: op.info, claim: op.claim(), changed: make(chan struct{}), ctx: ctx, cancel: cancel, done: make(chan struct{})}
}

// permanentCheck stands for the lifetime of a mapping that has none, a
// permanent UPnP mapping: it is renewed as well, because a gateway may forget
// it or get another address.
const permanentCheck = time.Hour

// start launches the renewal goroutine.
func (l *Lease) start() {
	if !l.m.g.Go("portmap.renew", func(context.Context) { l.renewLoop() }) {
		close(l.done)
	}
}

// renewLoop refreshes the mapping at half its lifetime until release. A
// failed renewal is retried at a quarter of the lifetime: the gateway may
// have rebooted, and a renewal then re-creates the mapping. A panic stops
// the renewals and reports the opening as lost; Close still deletes it.
func (l *Lease) renewLoop() {
	defer close(l.done)
	lifetime := l.granted.Lease
	if lifetime <= 0 {
		lifetime = permanentCheck
	}
	expires := l.m.clk.Now().Add(lifetime)
	t := timeshim.NewTimer(l.m.clk, renewAfter(lifetime, true))
	defer t.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-t.C:
		}
		var external netip.AddrPort
		var granted time.Duration
		var err error
		perr := life.Safe(pointRenew, func() {
			if err = faultinject.Point(pointRenew); err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(l.ctx, l.m.cfg.AttemptTimeout)
			defer cancel()
			external, granted, err = l.live.renew(ctx)
			if taken, ok := errors.AsType[*PortTakenError](err); ok && taken.Offered != 0 {
				removeWithin(l.ctx, l.live, compensateTimeout)
			}
		})
		if perr != nil {
			l.update(netip.AddrPort{}, granted)
			return
		}
		switch now := l.m.clk.Now(); {
		case err == nil:
			if granted > 0 {
				lifetime = granted
			}
			expires = now.Add(lifetime)
			l.update(external, granted)
		case !now.Before(expires) || isTaken(err):
			l.update(netip.AddrPort{}, granted)
		}
		t.Reset(renewAfter(lifetime, err == nil))
	}
}

func isTaken(err error) bool {
	_, ok := errors.AsType[*PortTakenError](err)
	return ok
}

// Info returns the opening as the gateway last granted it and a channel that
// is closed when that changes. External is the zero value while the opening
// is lost: its lifetime ran out without a renewal, or somebody else has the
// port. The Lease keeps trying,
// and a later renewal restores it. The channel is never closed without a
// change, not even by Close. A permanent UPnP mapping, one with Lease zero,
// is asked for again every half hour and counts as lost after an hour
// without success.
func (l *Lease) Info() (info protocol.PortMappingInfo, changed <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.info, l.changed
}

// Claim returns what a later run needs to take the opening over, or to remove
// it, if this one ends without closing the Lease. It can change whenever Info
// does. Store it then, as JSON for example.
func (l *Lease) Claim() Claim {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.claim
}

// update records what a renewal brought. granted is zero when it failed or
// the mapping is permanent; the lifetime then stays as it was.
func (l *Lease) update(external netip.AddrPort, granted time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	next := l.info
	next.External = external
	if granted > 0 {
		next.Lease = granted
	}
	if next == l.info {
		return
	}
	l.info = next
	if external.IsValid() {
		l.claim.External = external
	}
	close(l.changed)
	l.changed = make(chan struct{})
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
// the first.
func (l *Lease) Close() error { return l.releaseBy(time.Now().Add(releaseTimeout)) }

// releaseBy is Close with an explicit deadline. It is idempotent and safe
// for concurrent use; every call returns the result of the first.
func (l *Lease) releaseBy(deadline time.Time) error {
	l.once.Do(func() {
		if perr := life.Safe("portmap.release", func() { l.err = l.stopAndDelete(deadline) }); perr != nil {
			l.err = perr
		}
		l.m.forget(l)
	})
	return l.err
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
	return l.live.remove(ctx)
}
