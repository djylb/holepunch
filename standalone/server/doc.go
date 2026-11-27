// Package server is the network front end of the standalone deployment: it
// accepts the clients' TLS streams, authenticates them, keeps the hosts'
// registration links and hands every session stream to the broker, which
// transfers both dedicated signals together to its pairing host.
//
// # Streams
//
// Each accepted connection is TLS-terminated (Config.TLS) and its first
// message (package proto) decides what it is:
//
//   - Register: after the shared-token check (constant time, through SHA-256
//     digests) and Config.Authorize, the host is registered with the
//     broker and the stream becomes its registration link: the server
//     answers every Heartbeat, forwards Incoming notices, passes Transport
//     reports to Config.OnTransport, and drops the link after three silent
//     heartbeat intervals.
//   - Open: after the same checks the broker matches the dialer with the
//     host. The server replies with SessionInfo and transfers the dedicated
//     initiator signal to the broker.
//   - Join: a one-time ticket from Incoming authorizes the responder. The
//     server replies with SessionInfo and transfers the responder signal.
//     Once both signals arrive the broker can submit the pair to its host.
//
// A refused request gets a proto.Fail and the stream is closed.
//
// # Concurrency
//
// A registration link retains its reader. Writes to it are serialized and
// bounded by Config.WriteTimeout. User hooks (Authorize, OnTransport) run
// outside locks inside a recover boundary.
//
// # Ownership
//
// The server owns its listeners and every connection until it hands the
// connection to a broker session, which takes it unconditionally. Close
// closes the listeners and the connections the server still owns and joins
// its goroutines within 2 s. The broker is the caller's: close it after the
// server.
package server
