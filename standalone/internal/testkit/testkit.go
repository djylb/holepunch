// Package testkit holds the polling waits the module's tests share, bounded
// by the test binary's deadline. It is support for tests and depends only
// on the standard library.
package testkit

import (
	"testing"
	"time"
)

// maxPoll is the longest pause between two polls of WaitFor.
const maxPoll = 16 * time.Millisecond

// WaitBound returns the time available for a real-time wait. It reserves
// part of the remaining test time for failure reporting and cleanup. With
// no test deadline it returns a minute.
func WaitBound(tb testing.TB) time.Duration {
	tb.Helper()
	if t, ok := tb.(interface{ Deadline() (time.Time, bool) }); ok {
		if d, ok := t.Deadline(); ok {
			return max(time.Until(d)*9/10, time.Second)
		}
	}
	return time.Minute
}

// WaitFor polls cond on the test goroutine and fails tb if WaitBound elapses.
// Polling starts at a millisecond and backs off up to maxPoll.
func WaitFor(tb testing.TB, what string, cond func() bool) {
	tb.Helper()
	bound := WaitBound(tb)
	deadline := time.Now().Add(bound)
	if cond() {
		return
	}
	pause := time.Millisecond
	timer := time.NewTimer(pause)
	defer timer.Stop()
	for {
		<-timer.C
		if cond() {
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			tb.Fatalf("timed out after %v waiting for %s", bound, what)
		}
		pause = min(2*pause, maxPoll)
		timer.Reset(min(pause, remaining))
	}
}
