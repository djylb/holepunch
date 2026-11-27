// Package broker pairs a registered host with a dialer. Register binds a
// host ID to a live registration. Open reserves a pending request, checks
// its target access policy and delivers a one-time ticket on that link.
// Join redeems the ticket. Session.Offer consumes each dedicated signal
// and transfers both roles to the pairing host once they have arrived.
//
// Request IDs belong to the broker and correlate both dedicated streams
// with later transport reports. The pairing host creates its own protocol
// session and owns observation, peer admission and protocol quotas.
//
// The broker owns the pairing host and all pending requests. A failed or
// expired rendezvous closes all streams it received. Losing a registration
// cancels incomplete requests. Close stops every request and revokes each
// live registration. Hooks run outside the broker's lock.
package broker
