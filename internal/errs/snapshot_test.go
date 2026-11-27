package errs

import (
	"errors"
	"fmt"
	"testing"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/protocol"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func TestWrappedSnapshotRetainsCauses(t *testing.T) {
	cause := errors.New("mapper")
	failure := &hp.Error{Reason: protocol.ReasonLocalPortBindFailed, Err: cause, Diagnostics: &hp.Diagnostics{Counters: hp.Counters{Drops: map[string]int{"late": 3}}}}
	wrapped := fmt.Errorf("open: %w", errors.Join(hp.ErrDenied, failure))
	stored := Snapshot(wrapped)
	failure.Diagnostics.Counters.Drops["late"] = 0
	for range 2 {
		err := Snapshot(stored)
		for _, want := range []error{wrapped, failure, cause, hp.ErrDenied} {
			if !errors.Is(err, want) {
				t.Fatalf("lost cause %v", want)
			}
		}
		var e *hp.Error
		if !errors.As(err, &e) || e.Diagnostics.Counters.Drops["late"] != 3 {
			t.Fatalf("aliased or missing snapshot: %v", e)
		}
		e.Diagnostics.Counters.Drops["late"] = 2
	}
}
