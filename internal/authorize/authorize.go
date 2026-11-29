// Package authorize runs host and endpoint policy callbacks with isolated
// arguments before the operation can disclose information about a peer.
package authorize

import (
	"bytes"
	"context"
	"errors"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// Pair asks the host's required policy to authorize both authenticated peers.
func Pair(ctx context.Context, policy hp.Policy, initiator, responder hp.PeerID) error {
	if life.IsNil(ctx) || life.IsNil(policy) || len(initiator) == 0 || len(responder) == 0 {
		return &hp.Error{Reason: protocol.ReasonInvalidArgument, Detail: "pair_policy"}
	}
	return decide(ctx, "policy.AllowPair", func() error {
		return policy.AllowPair(ctx, bytes.Clone(initiator), bytes.Clone(responder))
	})
}

func decide(ctx context.Context, where string, fn func() error) error {
	if err := life.Cause(ctx); err != nil {
		return err
	}
	var denied error
	if pe := life.Safe(where, func() { denied = fn() }); pe != nil {
		denied = pe
	}
	if err := life.Cause(ctx); err != nil {
		return err
	}
	if denied != nil {
		return errors.Join(hp.ErrDenied, denied)
	}
	return nil
}
