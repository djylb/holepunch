// Package quicforward forwards TCP connections over pinned QUIC paths.
//
// Serve registers a host and connects each authorized incoming signal to its
// endpoint. A forward stream carries a target request and a bounded answer.
// The host enforces both its target list and the request's access policy. Its
// first successful exchange includes a receipt challenge, after which it
// confirms the direct connection and reports the result to the server.
//
// Connect maintains one path for its configured target. Local connections
// open streams on its current direct connection and retain them through a
// replacement until their relays finish. Both relay directions support TCP
// half-close.
package quicforward

import (
	"context"
	"log/slog"

	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/quicpath"
)

// ALPN identifies the forward stream request and receipt protocol.
const ALPN = "holepunch-quicforward/2"

func newEndpoint(cfg quicpath.EndpointConfig) (*quicpath.Endpoint, error) {
	cfg.ALPN = ALPN
	return quicpath.NewEndpoint(cfg)
}

// logEvent isolates application log handlers from the forwarding lifetime.
func logEvent(log *slog.Logger, level slog.Level, msg string, args ...any) {
	if log != nil {
		_ = life.Safe("quicforward.log", func() { log.Log(context.Background(), level, msg, args...) })
	}
}
