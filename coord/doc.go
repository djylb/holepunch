// Package coord pairs authenticated signaling channels and coordinates their
// UDP hole punch. Create one [Host] with [NewHost]. Supply an authorization
// policy and the addresses or listener groups to announce. The host owns the
// observer registry, the listeners it opens and the lifetime of each pair.
// A Base socket supplied by the caller is borrowed until [Host.Close].
//
// [Host.Pair] takes two peers in initiator, responder order. Pass nonempty
// identities established by the authenticated carrier and a dedicated,
// comparable signal for each peer. Pair consumes both signals on all outcomes.
// Authorization precedes registration and disclosure of session material.
// The host may serve concurrent pairs. Close cancels the pairs in progress
// and waits for cleanup.
//
// [PairResult] describes the UDP protocol outcome, including final reports
// actually received in initiator, responder order. A local QUIC handshake
// and application confirmation are separate events at each endpoint.
package coord
