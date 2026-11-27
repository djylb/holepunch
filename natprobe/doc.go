// Package natprobe is holepunch's server-side NAT observer.
//
// For a paired deployment, coord.NewHost starts the observer with the same
// route registry used by the coordinator. Configure its bound and announced
// addresses, port range and public STUN services in coord.HostConfig.
//
// A standalone observer can use [NewRegistry] and [NewServer] directly.
// A Registry indexes the registered routes and can be shared by several
// observer servers. The owner of each entry closes it after use.
// Start opens the server's observer groups. A group's UDP sockets may be
// announced at several addresses. [Server.ProbeSpecAt] fills the group's
// free Slots with current addresses. [Server.ProbeSpec] returns its static
// announcements. An Optional group that cannot bind is omitted in both.
//
// [STUNList] maintains the resolved addresses of third-party STUN servers.
// [ServerAddrs] collects configured, resolved and local interface addresses.
// [SpecSource] combines the lists and observer configuration for standalone
// measurement tools. [TraitsMemory] retains cross-session evidence about
// NAT characteristics.
//
// # Wire invariants
//
// A reply goes only to the probe's source. The reply bytes of one probe
// never exceed its bytes, at most two packets answer it and their lengths
// are random within the legal range. Every reply uses the native encrypted format.
// Unregistered routes are never decrypted; AEAD failures, replays and
// over-limit probes are dropped silently.
//
// # Concurrency
//
// Registry, Server and the TraitsMemory of NewTraitsMemory are safe for
// concurrent use. Each listener has ReadersPerListener reader goroutines
// that process packets inline, without queues; a session's state is guarded
// by a mutex per role, and replies are sealed and sent after it is released.
// The sandwich sink and the Logger are called outside every lock.
//
// # Ownership and failures
//
// A Server owns the listeners it opens and returns an explicitly borrowed
// Base to its owner with cleared deadlines. Close stops the workers before
// returning the socket. Its Registry belongs to the caller. Each packet is
// handled inside a recover boundary. A handler panic drops that packet.
package natprobe
