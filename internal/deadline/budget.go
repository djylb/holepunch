package deadline

import (
	"context"
	"time"

	"github.com/djylb/timeshim"
)

// WithBudget bounds a stage by one or more equal time intervals. Negative
// budgets leave the caller's deadline in force. Add each interval separately
// so the combined duration cannot overflow.
func WithBudget(ctx context.Context, clock timeshim.Clock, budget time.Duration, intervals int) (context.Context, context.CancelFunc) {
	if budget < 0 {
		return context.WithCancel(ctx)
	}
	end := clock.Now()
	for range intervals {
		end = end.Add(budget)
	}
	return timeshim.WithDeadline(ctx, clock, end)
}
