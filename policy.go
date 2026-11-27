package holepunch

import (
	"context"
	"errors"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// PeerID is an opaque identity bound by the application to an authenticated
// signaling channel. All bytes participate in identity and quota decisions.
type PeerID []byte

// Policy controls disclosure by a host and connection attempts by endpoints.
type Policy interface {
	AllowPair(ctx context.Context, initiator, responder PeerID) error
	BeforeAttempt(ctx context.Context, a AttemptInfo) (AttemptDecision, error)
}

// PolicyFuncs implements Policy with functions. A missing Pair denies the
// request. A missing Attempt accepts the suggested mode.
type PolicyFuncs struct {
	Pair    func(context.Context, PeerID, PeerID) error
	Attempt func(context.Context, AttemptInfo) (AttemptDecision, error)
}

// AllowPair decides whether the host may introduce the two authenticated peers.
func (f PolicyFuncs) AllowPair(ctx context.Context, initiator, responder PeerID) error {
	if f.Pair == nil {
		return ErrDenied
	}
	var err error
	if pe := life.Safe("policy.Pair", func() { err = f.Pair(ctx, initiator, responder) }); pe != nil {
		return errors.Join(ErrDenied, pe)
	}
	return err
}

// BeforeAttempt decides whether and in which mode to open the next channel.
func (f PolicyFuncs) BeforeAttempt(ctx context.Context, a AttemptInfo) (AttemptDecision, error) {
	if f.Attempt == nil {
		return AttemptDecision{}, nil
	}
	var decision AttemptDecision
	var err error
	if pe := life.Safe("policy.Attempt", func() { decision, err = f.Attempt(ctx, a) }); pe != nil {
		return AttemptDecision{}, errors.Join(ErrDenied, pe)
	}
	return decision, err
}

// AttemptInfo describes one attempt. Number starts at one and never repeats
// within a Path. BeforeAttempt sees an empty Decided. The signaling factory
// sees the final local request, which the wire negotiation can further narrow.
type AttemptInfo struct {
	Peer     PeerID
	Role     protocol.Role
	Number   uint64
	Failures int
	Mode     protocol.SessionMode
	Decided  protocol.SessionMode
}

// AttemptDecision accepts the suggested mode when Mode is empty.
type AttemptDecision struct {
	Mode protocol.SessionMode
}

// ErrDenied marks authorization failure or revocation.
var ErrDenied = errors.New("holepunch: permission denied")
