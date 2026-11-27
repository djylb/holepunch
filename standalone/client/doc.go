// Package client establishes authenticated signalling channels through a
// standalone server. Open sends a dialer's request. Serve registers a host,
// maintains its registration and joins each authorized incoming request on
// a dedicated stream. Both hand the stream to the application as a Signal
// after the standalone request and response have been exchanged.
//
// Use the signal with an Endpoint or with Punch. The broker's request ID
// in Channel.Info correlates application reports on the registration link.
// A lost registration reconnects with bounded backoff and presents its
// previous credential to recover its host ID.
//
// A caller owns the signal returned by Open. Serve closes each incoming
// signal after its handler returns. The handler receives a context bound to
// the registration lifetime. Client.Close cancels these handlers, closes any
// signals they still hold and joins for up to two seconds.
package client
