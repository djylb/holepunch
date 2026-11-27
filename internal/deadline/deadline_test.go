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
