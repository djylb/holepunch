package portmapper

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Config configures a Mapper. Network is required; the other fields have
// defaults.
type Config struct {
	// Network opens the Mapper's UDP request sockets (PCP, NAT-PMP, SSDP) with
	// purpose "portmap" and reports the local address that routes out of the
	// host. holepunch.SystemNetwork(), any holepunch.Network and nattest hosts
	// satisfy it. Its methods, and those of the connections it returns, are
	// called behind a recover boundary: a panic fails that one request. They
	// must honour ctx.
	Network interface {
		ListenPacket(ctx context.Context, network string, laddr netip.AddrPort, purpose string) (net.PacketConn, error)
		OutboundAddr(ctx context.Context, network string) (netip.Addr, error)
	}

	// DialContext opens the TCP connections for UPnP description and SOAP
	// requests for mappings of local, including renewal and deletion. A nil
	// function uses the system dialer. It must honour ctx.
	//holepunch:callback
	DialContext func(ctx context.Context, local netip.Addr, network, addr string) (net.Conn, error)

	// Watch makes the Mapper look out for a gateway that restarted and for a
	// host that moved, so that its openings are made again within seconds and
	// not at the next renewal, up to half their lease later. From the first
	// opening until Close it then follows the operating system's addresses and
	// default routes, and while there are openings it listens for the
	// gateway's announcements on UDP ports 5350 (PCP and NAT-PMP) and 1900
	// (UPnP; not on Windows, whose own service uses that port). These sockets
	// do not come from Network. Where one cannot be opened the Mapper works on
	// without it. Leave it off in a process that has no openings for long, or
	// whose Network is not the operating system's.
	Watch bool

	// AttemptTimeout bounds each network phase of a method: the PCP mapping
	// request and the NAT-PMP and UPnP probes (which run in parallel), each
	// NAT-PMP or UPnP mapping request, and each renewal. Default 1.2 s.
	AttemptTimeout time.Duration

	// DiscoverTimeout bounds how long a Map waits to learn the default
	// gateway and, for a socket bound to a wildcard address, the local address
	// that routes out (Network.OutboundAddr). Default 1 s.
	DiscoverTimeout time.Duration

	// MaxGatewayLookups bounds concurrent lookups for distinct source addresses.
	// The default is 16. A new source at capacity gets ErrNoGateway.
	MaxGatewayLookups int

	// Gateway returns the default gateway for the local source address, of the
	// same address family.
	// A nil function selects the operating system's routing table. Concurrent
	// lookups for a source share a single call. The Mapper caches its result
	// for one minute on success or five seconds on failure. A Map stops
	// waiting after DiscoverTimeout. Each lookup also has its own DiscoverTimeout
	// deadline and is canceled when the Mapper closes.
	Gateway func(ctx context.Context, local netip.Addr) (netip.Addr, error)
}

const (
	defaultAttemptTimeout  = 1200 * time.Millisecond
	defaultDiscoverTimeout = time.Second
)

func (c Config) withDefaults() Config {
	if c.MaxGatewayLookups <= 0 {
		c.MaxGatewayLookups = 16
	}
	if c.AttemptTimeout <= 0 {
		c.AttemptTimeout = defaultAttemptTimeout
	}
	if c.DiscoverTimeout <= 0 {
		c.DiscoverTimeout = defaultDiscoverTimeout
	}
	return c
}
