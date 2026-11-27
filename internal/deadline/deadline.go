// Package deadline implements resettable deadline signals for packet and stream sockets.
package deadline

import (
	"sync"
	"time"

	"github.com/djylb/timeshim"
)

// Signal is a resettable read or write deadline in the style of net.Pipe:
// a channel that is closed once the deadline has passed, closed by one timer
// of the network clock. Blocked calls select on the channel; moving the
// deadline keeps the channel while it is open, so they see the new time
// without being woken.
type Signal struct {
	revision uint64
	mu       sync.Mutex
	timer    timeshim.Timer
	cancel   chan struct{}
	stopped  bool // Set cannot arm another timer after Stop
}

// New creates an unset deadline.
func New() Signal { return Signal{cancel: make(chan struct{})} }

// ChannelClosed reports whether a signal channel has closed.
func ChannelClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// Set moves the deadline to t; the zero t removes it. After Stop it does
// nothing, so that a call racing with Close leaves no timer behind.
func (d *Signal) Set(clock timeshim.Clock, t time.Time) {
	var delay time.Duration
	if !t.IsZero() {
		delay = t.Sub(clock.Now())
	}
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.revision++
	rev := d.revision
	old := d.timer
	d.timer = nil
	if !t.IsZero() && delay <= 0 {
		if !ChannelClosed(d.cancel) {
			close(d.cancel)
		}
	} else if ChannelClosed(d.cancel) {
		d.cancel = make(chan struct{})
	}
	d.mu.Unlock()
	if old != nil {
		old.Stop()
	}
	if delay <= 0 {
		return
	}

	// A concurrent Set or Stop invalidates both this timer and its callback.
	timer := clock.AfterFunc(delay, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if rev == d.revision && !ChannelClosed(d.cancel) {
			close(d.cancel)
		}
	})
	d.mu.Lock()
	if rev == d.revision {
		d.timer = timer
		d.mu.Unlock()
		return
	}
	d.mu.Unlock()
	timer.Stop()
}

// Wait returns the channel that is closed when the current deadline passes.
func (d *Signal) Wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

// Expired reports whether the current deadline has passed.
func (d *Signal) Expired() bool { return ChannelClosed(d.Wait()) }

// Stop releases the timer when the conn closes, for good.
func (d *Signal) Stop() {
	d.mu.Lock()
	d.stopped = true
	d.revision++
	timer := d.timer
	d.timer = nil
	d.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
}
