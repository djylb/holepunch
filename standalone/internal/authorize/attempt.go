// Package authorize applies endpoint policy before opening a signal.
package authorize

import (
	"bytes"
	"context"
	"errors"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/internal/life"
)

// Attempt supplies independent copies of the peer to the policy and the
// factory. InteractiveOnly caps the requested mode before opening the channel.
func Attempt(ctx context.Context, policy hp.Policy, info hp.AttemptInfo, interactiveOnly bool) (hp.AttemptInfo, error) {
	if life.IsNil(ctx) || !info.Mode.Valid() || policy != nil && life.IsNil(policy) {
		return hp.AttemptInfo{}, &hp.Error{Reason: protocol.ReasonInvalidArgument, Detail: "attempt"}
	}
	if info.Mode == "" {
		info.Mode = protocol.ModeInteractive
	}
	info.Decided = ""
	var decision hp.AttemptDecision
	if err := life.Cause(ctx); err != nil {
		return hp.AttemptInfo{}, err
	}
	var denied error
	pe := hp.RecoverCallback("policy.BeforeAttempt", func() {
		if policy == nil {
			return
		}
		arg := info
		arg.Peer = bytes.Clone(info.Peer)
		decision, denied = policy.BeforeAttempt(ctx, arg)
	})
	if pe != nil {
		denied = pe
	}
	if err := life.Cause(ctx); err != nil {
		return hp.AttemptInfo{}, err
	}
	if denied != nil {
		return hp.AttemptInfo{}, errors.Join(hp.ErrDenied, denied)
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
