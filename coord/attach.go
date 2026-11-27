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

// bindSignals installs the whole set under the session lock. No start frame
// is queued until every link has a running reader and writer. Links that
// lost the race with shutdown never enter the session.
func (s *session) bindSignals(signals *[2]holepunch.Signal) (err error) {
	if !s.acquire() {
		return errSessionDone
	}
	defer s.release()
	var links [2]*link
	var adopted bool
	if pe := life.Safe("coord.attach", func() { err = s.installSignals(signals, &links, &adopted) }); pe != nil {
		s.mu.Lock()
		for i, l := range links {
			if l != nil && s.st.links[i] == l {
				adopted = true
				links[i] = nil
			}
		}
		s.mu.Unlock()
		if adopted {
			s.finish(internalTerm(pe))
			err = nil
		} else {
			err = pe
		}
	}
	for _, l := range links {
		if l != nil {
			l.close()
		}
	}
	return err
}

func (s *session) installSignals(signals *[2]holepunch.Signal, links *[2]*link, adopted *bool) (err error) {
	for i, sig := range signals {
		if life.IsNil(sig) {
			continue
		}
		if err := faultinject.Point(fiAttach); err != nil {
			return err
		}
		l := newLink(i, roleOf(i))
		l.conn, err = controlwire.NewConn(sig, controlwire.ConnOptions{
			Side: controlwire.SideServer, WriteTimeout: s.c.set.limits.WriteTimeout,
			MaxFrames: s.c.set.limits.FramesPerLink, InboxSize: 1,
			Intercept: l.intercept, Clock: s.c.set.clock,
		})
		if err != nil {
			return fmt.Errorf("%w: %w", errInvalidConn, err)
		}
		links[i] = l
		signals[i] = nil
	}
	now := s.c.set.clock.Now()
	var fx effects
	err = func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st.state == stateClosed {
			return errSessionDone
		}
		for r, l := range links {
			if l != nil && s.st.links[r] != nil {
				return errAlreadyAttached
			}
		}
		paired := links[0] != nil && links[1] != nil
		for _, l := range links {
			if l != nil {
				fx.merge(s.commitAttachLocked(l, now, paired))
			}
		}
		*adopted = true
		clear(links[:])
		return nil
	}()
	if err == nil {
		s.apply(fx)
	}
	return err
}

func (s *session) bindSignal(role protocol.Role, sig holepunch.Signal) error {
	r, ok := roleIndex(role)
	if !ok {
		return errInvalidRole
	}
	if life.IsNil(sig) {
		return errInvalidConn
	}
	var signals [2]holepunch.Signal
	signals[r] = sig
	return s.bindSignals(&signals)
}

// commitAttach installs the link unless the session ended: it queues
// punch_start (with this link's summary_wait_ms) and ping#1, moves the state
// forward, re-arms the timer and starts the session goroutine with the first
// link. The link is installed before anything that can fail, so that finish
// closes it whatever happens next.
func (s *session) commitAttachLocked(l *link, now time.Time, paired bool) effects {
	st := &s.st
	r := l.idx
	if st.state == stateClosed {
		return effects{}
	}
	t := s.since(now)
	l.attachAt = t
	l.frames = newBucket(s.c.set.limits.FrameRate, now)
	l.assistIn = newBucket(s.c.set.limits.AssistIn, now)
	l.relayTo = newBucket(s.c.set.limits.AssistRelay, now)
	st.links[r] = l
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
		remaining := st.deadline - t
		if paired {
			remaining = 0
		}
		start.Timeouts.SummaryWaitMs = summaryWaitMs(remaining, s.to, s.ttl)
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
