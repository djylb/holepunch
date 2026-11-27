package authorize

import (
	"bytes"
	"context"
	"errors"
	"testing"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/protocol"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func TestAttemptModesAndIdentity(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		suggest, request, want protocol.SessionMode
		interactive, denied    bool
	}{
		{"default", "", "", protocol.ModeInteractive, false, false},
		{"policy requests background", protocol.ModeInteractive, protocol.ModeBackground, protocol.ModeBackground, false, false},
		{"local ceiling", protocol.ModeBackground, "", protocol.ModeInteractive, true, false},
		{"policy refuses ceiling", protocol.ModeInteractive, protocol.ModeBackground, "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := hp.PeerID{0, 0xff, 0, 42}
			info := hp.AttemptInfo{Peer: peer, Role: protocol.RoleResponder, Number: 17, Failures: 3, Mode: tc.suggest}
			var held hp.PeerID
			policy := hp.PolicyFuncs{Attempt: func(_ context.Context, a hp.AttemptInfo) (hp.AttemptDecision, error) {
				if a.Decided != "" || a.Number != 17 || a.Failures != 3 || a.Role != info.Role || a.Mode == "" || !bytes.Equal(a.Peer, peer) {
					t.Fatalf("unexpected policy input %+v", a)
				}
				held = a.Peer
				held[1] = 5
				return hp.AttemptDecision{Mode: tc.request}, nil
			}}
			got, err := Attempt(t.Context(), policy, info, tc.interactive)
			if tc.denied {
				if !errors.Is(err, hp.ErrDenied) {
					t.Fatalf("expected denial, got %v", err)
				}
				return
			}
			if err != nil || got.Decided != tc.want || !bytes.Equal(got.Peer, []byte{0, 0xff, 0, 42}) {
				t.Fatalf("factory input %+v, %v", got, err)
			}
			got.Peer[1] = 7
			if peer[1] != 0xff || held[1] != 5 {
				t.Fatal("peer identities alias across callbacks")
			}
		})
	}
}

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

func TestRecoveredPolicyCause(t *testing.T) {
	cause := errors.New("policy unavailable")
	policy := hp.PolicyFuncs{Attempt: func(context.Context, hp.AttemptInfo) (hp.AttemptDecision, error) { panic(cause) }}
	_, err := Attempt(t.Context(), policy, hp.AttemptInfo{Peer: hp.PeerID("peer")}, false)
	var pe *hp.PanicError
	if !errors.Is(err, hp.ErrDenied) || !errors.Is(err, cause) || !errors.As(err, &pe) {
		t.Fatalf("policy panic: %v", err)
	}
}
