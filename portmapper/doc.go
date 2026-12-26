// Package portmapper asks the local gateway to forward a UDP or TCP port, or
// to open one in its IPv6 firewall, with PCP (RFC 6887), NAT-PMP (RFC 6886)
// or UPnP IGD, and keeps the opening alive until it is released.
//
// Stability: beta. The API may change in a minor release.
//
// # Use
//
// *Mapper satisfies holepunch.PortMapper without glue: pass portmapper.New(cfg)
// as holepunch.Options.Sockets.PortMapper; the client runtime itself never links this
// package. Map takes and returns the protocol types and only reads the
// socket's local address. It does not wrap, read, write or close the socket,
// so the caller keeps every capability of it (syscall.Conn, HopLimiter) and
// owns the release function; the winning socket's release moves to
// Session.Close. Mapper.Close is the backstop that deletes whatever is left.
//
// Everything else goes through [Mapper.Open]: a TCP listener, an IPv6 address
// (PCP MAP on the IPv6 gateway or UPnP WANIPv6FirewallControl:1; NAT-PMP is
// IPv4 only) and, with Request.OtherDevice, the port of another device behind
// the same gateway. The [Lease] it returns also tells when a renewal brought
// another external address and when the opening was lost. TCP and UDP can use
// the same port number. Close each Lease before the socket it opens.
//
// An opening says what the gateway agreed to, not that a stranger gets in:
// another NAT or firewall may stand above it.
//
// # Looking at a gateway
//
// [Mapper.Probe] tells which methods the gateway answers and why the others
// do not work, and opens nothing. The [GatewayID] with it tells whether that is
// the same router as another time. [Mapper.List] returns the port mappings that
// a UPnP gateway shows, whoever made them.
//
// # External port and ownership
//
// The external port of a Request is a suggestion unless Request.Exact is set;
// then somebody else's port is a [PortTakenError], which names the holder if
// UPnP shows it. A mapping of somebody else is never replaced or removed.
// What counts as ours is a mapping to the same internal address and port and,
// for UPnP, with our description, as far as the gateway shows it; PCP has a
// nonce for this. A gateway that shows no mappings is believed when it accepts
// one, and only what this Mapper made is then deleted.
//
// A program that may crash stores [Lease.Claim]. One that restarts on purpose
// ends its leases with [Lease.Leave] instead of Close and stores the Claims it
// returns. The next run hands them to
// Request.Claim to take the openings over, or to [Mapper.Remove]. Neither touches
// what a Lease of the same Mapper holds, so that the parts of a program can
// share one.
//
// # A gateway that restarts, a host that moves
//
// PCP and NAT-PMP answers tell how long the gateway has kept its mappings. An
// answer that shows a restart, to whatever request, has the Mapper confirm
// all openings there, which makes the lost ones again. With Config.Watch the
// Mapper also hears the announcements a gateway makes when it starts, PCP's and
// NAT-PMP's as well as UPnP's, and notices when this host gets another address
// or default gateway. Anybody on the network can send an announcement, so it
// only causes a check, the first at once and further ones at growing intervals,
// from a minute up to an hour. Several openings are checked up to 5 s apart.
// A Lease follows this host to another network, unless Request.SameGateway ends
// it there.
// Without any of these signs, as with a UPnP gateway that neither says goodbye
// nor tells that it started anew, the next renewal finds out, at half the lease
// at the latest: a shorter lease then is the remedy.
//
// Leases run on while this machine sleeps. The Mapper counts that time where the
// system tells it (Linux, Android, macOS, iOS, OpenBSD and Windows) and renews
// within a minute of waking up, or, with Config.Watch, as soon as the system
// reports a change of its network. Until then Info shows the opening as it was.
// Setting the wall clock has no effect.
//
// Each refresh looks up this host's address and gateway. An opening
// whose Request left the internal address unspecified moves along to a new
// address, and every opening to a new gateway. The old one is removed if that
// gateway can still be reached and lets this host do so.
//
// # How a mapping is made
//
// Map and Open wait at most Config.DiscoverTimeout for the default
// gateway. Each then runs three operations in parallel, each bounded by
// Config.AttemptTimeout:
// a PCP MAP request, a NAT-PMP external-address request and a UPnP discovery
// (SSDP, device description, GetExternalIPAddress). Only the PCP request has
// an effect on the gateway. The most preferred method that answered —
// PCP, then NAT-PMP, then UPnP — provides the mapping (the method of a Claim
// goes before all others and alone), so a less preferred
// mapping is never created and left behind. The Mapper cleans up abandoned
// mappings in the background. If a create reply was lost, it attempts a
// compensating delete for PCP and NAT-PMP. For UPnP the requested external
// port could belong to another client, so the Mapper leaves it alone.
//
// The gateway lookup reads the operating system's routing table — Linux
// /proc/net/route, the darwin and BSD routing table through sysctl
// (NET_RT_DUMP), Windows GetIpForwardTable — unless Config.Gateway replaces
// it. The gateway must serve the interface of the local source address.
// Concurrent calls for that source share the lookup and its cached result.
// The next Map refreshes an entry when the gateway has stopped answering,
// and Config.Watch drops them all when the host's routes change.
// A lookup that fails — Android may refuse /proc/net/route to ordinary apps
// — makes Map return ErrNoGateway: port mapping is off for that session and
// hole punching goes on without it.
//
// # Concurrency
//
// Every method is safe for concurrent use. Each Mapper runs the package's
// goroutines: the parallel phase of each Map, the
// gateway lookup, one renewal goroutine per Lease, the background deletes and,
// with Config.Watch, one that follows the host and one per listening socket. Close cancels them and joins them. Besides these, only
// the callbacks of context.AfterFunc that close request sockets and the
// connection goroutines of net/http run, and neither outlives its request.
// A panic in a step — including one in Config.Network, in the connections it
// returns or in Config.Gateway, all called behind a recover boundary — fails
// only that step: a renewal stops, an attempt counts as failed, and Map
// returns the panic as an error. There is no package-level state; the gateway
// cache and its single-flight lookup belong to the Mapper, and a caller
// typically creates one Mapper per process.
//
// Network waits (retransmissions, attempt and release bounds) use real time,
// because socket deadlines need it. The renewal schedule, the gateway cache and
// the comparison of a gateway's epochs use the Mapper's clock, which goes by
// the time that passes, sleep included. While there is a Lease its timer
// fires at least once a minute.
//
// # Resource ownership
//
// Every UDP socket the Mapper opens comes from Config.Network with purpose
// "portmap" and network "udp4" or "udp6", has the Windows ICMP reports switched off,
// belongs to a single request (one create, renewal or delete, or
// one SSDP search) and is closed when the request ends. The end of the
// request's context closes it at once; that is how a blocked read is
// interrupted, so no read deadline is ever moved from another goroutine.
// The sockets of Config.Watch are the exception: they only listen, come from
// the operating system, and are open while there is a Lease.
// UPnP's HTTP requests go through the Mapper's own
// net/http client, which dials TCP itself because holepunch.Network has no
// TCP; keep-alive is off, so no connection outlives its request.
//
// # Bounds
//
// Map and Open return within Config.DiscoverTimeout plus twice
// Config.AttemptTimeout, or earlier when the context ends; a Claim can add
// twice Config.AttemptTimeout. A concurrent
// Close can add up to 2 s for cleanup. Release and Close return within 2 s.
// An unconfirmed delete returns an error. A finite lease then expires on
// its own, while a permanent UPnP mapping may require manual removal.
package portmapper
