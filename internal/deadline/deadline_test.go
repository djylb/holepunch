package deadline

import (
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/timeshim"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

type stoppingClock struct {
	timeshim.Clock
	signal *Signal
}

func (c stoppingClock) AfterFunc(d time.Duration, f func()) timeshim.Timer {
	c.signal.Stop()
	return c.Clock.AfterFunc(d, f)
}

func TestStopDuringArm(t *testing.T) {
	signal := New()
	clock := timeshim.NewFake(time.Time{})
	signal.Set(stoppingClock{Clock: clock, signal: &signal}, clock.Now().Add(time.Hour))
	if clock.Pending() != 0 || signal.Expired() {
		t.Fatal("a stopped deadline retained a timer or signaled expiry")
	}
}

type advancingClock struct {
	*timeshim.Fake
	step time.Duration
}

func (c *advancingClock) Now() time.Time {
	now := c.Fake.Now()
	if c.step > 0 {
		step := c.step
		c.step = 0
		c.Advance(step)
	}
	return now
}

func TestSignalKeepsAbsoluteDeadlineWhenClockMoves(t *testing.T) {
	c := &advancingClock{Fake: timeshim.NewFake(time.Time{}), step: 300 * time.Millisecond}
	d := New()
	defer d.Stop()
	at := c.Fake.Now().Add(time.Second)
	d.Set(c, at)
	c.AdvanceTo(at.Add(-time.Nanosecond))
	if d.Expired() {
		t.Fatal("expired before the deadline")
	}
	c.AdvanceTo(at)
	if !d.Expired() {
		t.Fatal("missed the deadline")
	}
}
