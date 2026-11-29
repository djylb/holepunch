package authorize

import (
	"context"
	"errors"
	"testing"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/goroutines"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func TestCancelWhileAuthorizing(t *testing.T) {
	cause := errors.New("access window ended")
	ctx, cancel := context.WithCancelCause(t.Context())
	policy := hp.PolicyFuncs{Pair: func(context.Context, hp.PeerID, hp.PeerID) error {
		cancel(cause)
		return errors.New("decision arrived late")
	}}
	err := Pair(ctx, policy, hp.PeerID("a"), hp.PeerID("b"))
	if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) || errors.Is(err, hp.ErrDenied) {
		t.Fatalf("cancellation classification: %v", err)
	}
}
