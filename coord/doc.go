// Package coord pairs authenticated signaling channels and coordinates their
// UDP and TCP hole punches. Create one [Host] with [NewHost]. Supply an authorization
// policy and the addresses or listener groups to announce. The host owns the
// observer registry, the listeners it opens and the lifetime of each pair.
// A Base socket supplied by the caller is borrowed until [Host.Close].
//
// [Host.Open] authorizes both authenticated identities and attaches a
// dedicated initiator signal. The initiator can probe while the responder
// connects. [PendingPair.Join] consumes the expected responder's dedicated
// signal and waits for the result. Call [PendingPair.Abort] to end a pending
// pairing with an explicit reason and detail. The opening context and the
// bind deadline bound the wait for a responder. [Host.Close] cancels active
// pairings and waits for cleanup. STUN addresses resolve in the background,
// or when a pair opens for a host without observers.
//
// [PairResult] describes the UDP protocol outcome, including final reports
// actually received in initiator, responder order. A local QUIC handshake
// and application confirmation are separate events at each endpoint.
//
// [CoordinateTCP] schedules rounds for two tcppath.Attempt calls.
// [Host.IntroduceTCP] exchanges candidates from dedicated, authenticated
// TCP observation connections. For TCP alone, set [HostConfig.NoObserver]
// and deliver the results over the application's private signaling channel.
package coord
