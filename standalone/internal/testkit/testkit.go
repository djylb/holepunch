// Package testkit holds the polling waits the module's tests share, bounded
// by the test binary's deadline. It depends on the standard library only.
package testkit

import (
	"testing"
	"time"
)

// maxPoll is the longest pause between two polls of WaitFor.
const maxPoll = 16 * time.Millisecond

// WaitFor polls cond on the test goroutine and fails the test if time runs out.
// It leaves time before the test binary's deadline for failure reporting and
// cleanup. Without a test deadline it waits for up to a minute.
func WaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	bound := time.Minute
	if d, ok := t.Deadline(); ok {
		bound = max(time.Until(d)*9/10, time.Second)
	}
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
			t.Fatalf("timed out after %v waiting for %s", bound, what)
		}
		pause = min(2*pause, maxPoll)
		timer.Reset(min(pause, remaining))
	}
}
