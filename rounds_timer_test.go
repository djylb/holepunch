package holepunch

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

type roundStepClock struct {
	*timeshim.Fake
	step time.Duration
}

func (c *roundStepClock) Now() time.Time {
	now := c.Fake.Now()
	if d := c.step; d != 0 {
		c.step = 0
		c.Advance(d)
	}
	return now
}

func TestSleepUntilUsesRoundDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &roundStepClock{Fake: timeshim.NewFake(time.Time{}), step: 250 * time.Millisecond}
		rt := &runtime{clk: c}
		target := c.Fake.Now().Add(time.Second)
		finished := make(chan error, 1)
		go func() { finished <- rt.sleepUntil(t.Context(), target) }()
		synctest.Wait()
		c.AdvanceTo(target.Add(-time.Nanosecond))
		synctest.Wait()
		select {
		case err := <-finished:
			t.Fatalf("round fired early: %v", err)
		default:
		}
		c.AdvanceTo(target)
		synctest.Wait()
		select {
		case err := <-finished:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("round missed its deadline")
		}
	})
}
