// Package holepunch establishes a direct UDP path between two peers using a
// coordinator and an authenticated Signal. Each side supplies a dedicated,
// reliable, ordered message channel, or wraps an already protected stream
// with StreamSignal after exchanging any application headers.
//
//	sess, err := holepunch.Punch(ctx, holepunch.StreamSignal(conn), opts)
//	if err != nil {
//		return err
//	}
//	defer sess.Close()
//	pc := sess.PacketConn()
//	peer := sess.Result().Path.RemoteAddr
//
// Punch consumes the signal and closes it before returning. On success the
// Session owns the confirmed UDP sockets and their port mappings. Close
// releases mappings before closing sockets. Detach transfers both duties
// to the caller. The handshake readers have stopped before delivery and
// the socket deadlines and hop limits have been restored. FilterResidual
// lets a datagram protocol discard late authenticated handshake packets.
//
// SocketOptions supplies address and port preferences, address-family
// restrictions, optional port mapping, path count and local probe limits.
// Env supplies the clock,
// network access and logger. The coordinator sets the probe and handshake
// budgets within protocol limits. Diagnostics describes NAT observations,
// candidate paths, timings and outcomes. Use errors.As to inspect an Error
// and errors.Is to distinguish cancellation and port conflicts.
//
// For TCP, use tcppath.Connect with your own signaling and authentication.
// coord.Host.IntroduceTCP pairs observations from authenticated peers.
// For lower-level port sharing use tcpsock. No external STUN is required.
//
// Package coord hosts the coordinator and observers. The quicpath module
// provides authenticated QUIC delivery and continued path supervision.
// Packages nattest and holepunchtest provide simulated networks and
// in-memory signaling for tests.
package holepunch
