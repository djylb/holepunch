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

// Attempt supplies independent copies of the peer to the policy and the
// factory. InteractiveOnly caps the requested mode before opening the channel.
func Attempt(ctx context.Context, policy hp.Policy, info hp.AttemptInfo, interactiveOnly bool) (hp.AttemptInfo, error) {
	if life.IsNil(ctx) || len(info.Peer) == 0 || !info.Mode.Valid() || policy != nil && life.IsNil(policy) {
		return hp.AttemptInfo{}, &hp.Error{Reason: protocol.ReasonInvalidArgument, Detail: "attempt"}
	}
	if info.Mode == "" {
		info.Mode = protocol.ModeInteractive
	}
	info.Decided = ""
	var decision hp.AttemptDecision
	err := decide(ctx, "policy.BeforeAttempt", func() error {
		if policy == nil {
			return nil
		}
		arg := info
		arg.Peer = bytes.Clone(info.Peer)
		var err error
		decision, err = policy.BeforeAttempt(ctx, arg)
		return err
	})
	if err != nil {
		return hp.AttemptInfo{}, err
	}
	if !decision.Mode.Valid() {
		return hp.AttemptInfo{}, &hp.Error{Reason: protocol.ReasonInvalidArgument, Detail: "attempt_mode"}
	}
	if interactiveOnly && decision.Mode == protocol.ModeBackground {
		return hp.AttemptInfo{}, hp.ErrDenied
	}
	info.Decided = decision.Mode
	if info.Decided == "" {
		info.Decided = info.Mode
		if interactiveOnly {
			info.Decided = protocol.ModeInteractive
		}
	}
	info.Peer = bytes.Clone(info.Peer)
	return info, nil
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
