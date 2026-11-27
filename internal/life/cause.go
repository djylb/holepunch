package life

import (
	"context"
	"errors"
)

// Cause preserves both cancellation classification and a caller's cause.
func Cause(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	cause := context.Cause(ctx)
	// Err is one of the two standard context errors. Comparing in this
	// direction also avoids invoking application code on a custom cause.
	if cause == nil || errors.Is(err, cause) {
		return err
	}
	return errors.Join(err, cause)
}
