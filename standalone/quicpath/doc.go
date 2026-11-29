// Package quicpath delivers and supervises pinned QUIC connections over
// UDP paths established through a holepunch coordinator.
//
// Create one [Endpoint] with [NewEndpoint]. Each [Endpoint.Connect] takes
// ownership of a fresh, dedicated signal. Both peers present certificates
// and check the pin received in the authenticated signaling exchange.
// To require an independent binding between the remote peer's identity
// and certificate, supply [PathOptions.Peer] and [PathOptions.VerifyPeer]. An
// empty Peer uses the signaled pin alone. [Endpoint.LocalPin]
// provides the digest to distribute through the application's trust channel.
//
// [Direct.QUIC] returns the connection for application streams or datagrams.
// The application records its first verified round trip with [Direct.Confirm]
// or ends a failed admission with [Direct.Reject]. [Direct.Close] releases
// the connection. Cancellation of a completed Connect's context leaves its
// Direct usable. [Endpoint.Close] also closes outstanding direct connections.
//
// [Endpoint.Maintain] supervises one authorization scope. It obtains a new
// signal from the supplied [OpenFunc] for each attempt. Give [Path.Events]
// one reader. Its buffer holds two events, enough for one per live generation.
// When it is full, supervision pauses if it needs to publish another event.
// An [Up] event delivers a Direct and [Down] identifies the generation that
// ended. Other callers may use [Path.Wait] or [Path.Current] to borrow the
// latest published connection. The path owns retry scheduling. Call
// [Path.NetworkChanged] after a topology change and [Path.Revoke] on
// authorization withdrawal. Revoke waits for all owned generations to close.
// The path's context controls its full lifetime.
//
// [Endpoint.ConnectSet] returns an explicit [TransportSet] for callers
// that want to select among confirmed UDP routes. Close the set after its
// last connection to reclaim the shared transports and sockets.
package quicpath
