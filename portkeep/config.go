package portkeep

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/tcpsock"
)

// Endpoint is a TCP port that listens and dials at the same time, as
// *tcpsock.Endpoint does.
type Endpoint interface {
	net.Listener
	LocalAddr() netip.AddrPort
	DialContext(ctx context.Context, remote netip.AddrPort) (net.Conn, error)
}

// Config describes a port to keep open. Network and Observers are required.
type Config struct {
	// Network opens the UDP socket, finds this host's outbound address and
	// resolves names. Its methods must honour ctx.
	Network holepunch.Network

	// ListenTCP opens TCP ports. A nil function selects tcpsock.Listen; use
	// one of your own to set tcpsock.Config. It must honour ctx.
	//holepunch:callback
	ListenTCP func(ctx context.Context, local netip.AddrPort) (Endpoint, error)

	// DialChecker connects to an entry of Checkers. A nil function opens a
	// plain TCP connection from another local port. It must not use the kept
	// port and must honour ctx.
	//holepunch:callback
	DialChecker func(ctx context.Context, checker string) (net.Conn, error)

	// Mapper, when set, is asked for an opening of the port in the router
	// above before the port is used, which the way out then shares.
	Mapper *portmapper.Mapper

	// Request says how to ask for the opening: under which description, for
	// which external port, with which methods. Its Network and Internal are
	// those of the port. A Claim, State.Claim of an earlier run, is used until
	// the opening is made.
	Request portmapper.Request

	// Observers are STUN servers as host:port, in order of preference, for
	// the port's own transport. The first two are used at a time, so that
	// one may fail without losing the port, and the others replace them. For
	// TCP they must leave the connection open between queries
	// (stun.DefaultTCPServers).
	Observers []string

	// Checkers are the addresses, host:port, of [Checker] servers that try
	// to reach the port from outside. They must not share an address with an
	// observer. Without one the reachability stays unknown. A checker that got
	// in proves nothing new for 10 minutes, because the port answered it.
	Checkers []string

	// Local is the address and port to keep. An unspecified address, or the
	// zero value, stands for the host's outbound address of that family
	// (IPv4 for the zero value), and the port moves along when it changes.
	// Port zero selects a free port, which is kept from then on.
	Local netip.AddrPort

	// Interval is the time between two queries on a connection or flow. It
	// has to be shorter than the NAT's timeout and the observer's patience.
	// Default 30 s for TCP and 20 s for UDP.
	Interval time.Duration

	// Timeout bounds each connection attempt, query and name lookup.
	// Default 5 s.
	Timeout time.Duration

	// Recheck is the time between two reachability checks of an unchanged
	// address. After a check that established nothing the next one follows
	// sooner, a minute later at first. Default 1 h.
	Recheck time.Duration
}

const (
	defaultTimeout = 5 * time.Second
	defaultRecheck = time.Hour
	purpose        = "portkeep" // of Network.ListenPacket
)

func withDefaults(cfg Config, interval time.Duration) (Config, error) {
	if life.IsNil(cfg.Network) {
		return cfg, errors.New("portkeep: Config.Network is nil")
	}
	if len(cfg.Observers) == 0 {
		return cfg, errors.New("portkeep: no observer")
	}
	for _, list := range [][]string{cfg.Observers, cfg.Checkers} {
		for _, addr := range list {
			if _, _, err := splitHostPort(addr); err != nil {
				return cfg, err
			}
		}
	}
	if cfg.Interval < 0 || cfg.Timeout < 0 || cfg.Recheck < 0 {
		return cfg, errors.New("portkeep: negative duration")
	}
	cfg.Interval = cmp.Or(cfg.Interval, interval)
	cfg.Timeout = cmp.Or(cfg.Timeout, defaultTimeout)
	cfg.Recheck = cmp.Or(cfg.Recheck, defaultRecheck)
	if !cfg.Local.Addr().IsValid() {
		cfg.Local = netip.AddrPortFrom(netip.IPv4Unspecified(), cfg.Local.Port())
	}
	cfg.Local = netip.AddrPortFrom(cfg.Local.Addr().Unmap(), cfg.Local.Port())
	return cfg, nil
}

func listenSystem(ctx context.Context, local netip.AddrPort) (Endpoint, error) {
	e, err := tcpsock.Listen(ctx, local)
	if err != nil {
		return nil, err // not a nil *tcpsock.Endpoint in an interface
	}
	return e, nil
}

func splitHostPort(addr string) (host string, port uint16, err error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, fmt.Errorf("portkeep: %w", err)
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 || host == "" {
		return "", 0, fmt.Errorf("portkeep: bad address %q", addr)
	}
	return host, uint16(n), nil
}

// suffix is the family part of the network names of net.
func suffix(ip netip.Addr) string {
	if ip.Is6() {
		return "6"
	}
	return "4"
}

// listenTCP, resolve and outbound call the caller's functions behind a
// recover boundary.
func (cfg *Config) listenTCP(ctx context.Context, local netip.AddrPort) (e Endpoint, err error) {
	listen := cfg.ListenTCP
	if listen == nil {
		listen = listenSystem
	}
	if perr := life.Safe("portkeep.ListenTCP", func() { e, err = listen(ctx, local) }); perr != nil {
		return nil, perr
	}
	if err == nil && life.IsNil(e) {
		err = errors.New("portkeep: ListenTCP returned no endpoint")
	}
	return e, err
}

// resolve returns the first address of addr in the family of local.
func (cfg *Config) resolve(ctx context.Context, addr string, local netip.Addr) (netip.AddrPort, error) {
	host, port, err := splitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	var ips []netip.Addr
	perr := life.Safe("Network.LookupNetIP", func() { ips, err = cfg.Network.LookupNetIP(ctx, "ip"+suffix(local), host) })
	if err := cmp.Or(perr, err); err != nil {
		return netip.AddrPort{}, err
	}
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.BitLen() == local.BitLen() {
			return netip.AddrPortFrom(ip, port), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("portkeep: %s has no address of the port's family", host)
}

// outbound returns the address to bind: Local's, or the host's outbound one.
func (cfg *Config) outbound(ctx context.Context) (ip netip.Addr, err error) {
	if ip = cfg.Local.Addr(); !ip.IsUnspecified() {
		return ip, nil
	}
	network := "udp" + suffix(ip)
	perr := life.Safe("Network.OutboundAddr", func() { ip, err = cfg.Network.OutboundAddr(ctx, network) })
	if err = cmp.Or(perr, err); err != nil {
		return netip.Addr{}, fmt.Errorf("portkeep: no way out: %w", err)
	}
	return ip.Unmap(), nil
}
