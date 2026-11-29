package coord

import (
	"context"
	"fmt"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/controlwire"
	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// attachSignal reports whether the control connection took ownership.
func (s *session) attachSignal(r int, signal holepunch.Signal, probe *protocol.ProbeSpec) (consumed bool, err error) {
	if !s.acquireOpen() {
		return false, errSessionDone
	}
	defer s.release()
	var l *link
	var attached bool
	panicErr := life.Safe("coord.attach", func() {
		if err = faultinject.Point(fiAttach); err != nil {
			return
		}
		l = newLink(r, roleOf(r))
		l.conn, err = controlwire.NewConn(signal, controlwire.ConnOptions{
			Side: controlwire.SideServer, WriteTimeout: s.c.set.limits.WriteTimeout,
			MaxFrames: s.c.set.limits.FramesPerLink, InboxSize: 1,
			Intercept: l.intercept, Clock: s.c.set.clock,
		})
		if err != nil {
			err = fmt.Errorf("%w: %w", errInvalidConn, err)
			return
		}
		consumed = true
		now := s.c.set.clock.Now()
		var fx effects
		err = func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.st.state == stateClosed {
				return errSessionDone
			}
			s.st.links[r] = l
			attached = true
			if probe != nil {
				s.updateProbeLocked(r, *probe)
			}
			fx = s.commitAttachLocked(l, now)
			return nil
		}()
		if err == nil {
			s.apply(fx)
		}
	})
	if consumed && !attached {
		l.close()
	}
	if panicErr != nil {
		if !attached {
			return consumed, panicErr
		}
		s.finish(internalTerm(panicErr))
	}
	return consumed, err
}

// updateProbeLocked installs the per-peer announcement before punch_start.
func (s *session) updateProbeLocked(r int, probe protocol.ProbeSpec) {
	start := &s.starts[r]
	probe = prepareProbe(probe, start.Probe.Families, s.ablate.SinglePortProbe)
	probe.Warm = start.Probe.Warm
	probe.Incremental = s.c.incrementalFor(probe)
	start.Probe = probe
	start.Control = s.c.controlSpec(probe, s.ablate)
	if s.handle != nil {
		s.unobserved = unobservedFamilies([2]protocol.ProbeSpec{s.starts[0].Probe, s.starts[1].Probe})
		s.handle.Announce(roleOf(r), probe.Observers)
	}
}

// commitAttach installs the link unless the session ended: it queues
// punch_start (with this link's summary_wait_ms) and ping#1, moves the state
// forward, re-arms the timer and starts the session goroutine with the first
// link. The link is installed before anything that can fail, so that finish
// closes it whatever happens next.
func (s *session) commitAttachLocked(l *link, now time.Time) effects {
	st := &s.st
	r := l.idx
	t := s.since(now)
	l.attachAt = t
	l.frames = newBucket(s.c.set.limits.FrameRate, now)
	l.assistIn = newBucket(s.c.set.limits.AssistIn, now)
	l.relayTo = newBucket(s.c.set.limits.AssistRelay, now)
	st.updated = t
	var fx effects
	other := st.links[1-r]
	start := s.starts[r].Clone()
	if other != nil {
		start.Timeouts.SummaryWaitMs = summaryWaitMs(0, s.to, s.ttl)
		st.state = stateProbing
		st.deadline = t + ms(s.to.ProbeTimeoutMs) + s.ttl.reportSlack
		s.c.limiter.leavePending(&st.quota)
	} else {
		start.Timeouts.SummaryWaitMs = summaryWaitMs(st.deadline-t, s.to, s.ttl)
		st.state = stateBinding
	}
	fx.merge(s.sendMarkedLocked(r, start, &l.markStart, nil, time.Time{}))
	fx.merge(s.sendPingLocked(r))
	if !st.loop {
		st.loop = true
		s.refs.Add(1) // the session goroutine's share; it drops it when it returns
		if !s.group.Go("coord.session", func(context.Context) { s.run() }) {
			s.refs.Add(-1) // never the last reference: finish has not dropped its own
		}
	}
	s.kick() // the session goroutine picks up the new link
	s.rearmLocked(t)
	s.c.emit(event{Kind: evAttached, At: now, SessionID: s.id, Role: l.role, Labels: s.labels,
		Data: attachedData{ClientKey: s.keys[r]}})
	return fx
}
