package coord

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/hostaddr"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/udpsock"
	"github.com/djylb/timeshim"
)

// hostObserver owns every observer resource used by a pairing. The DNS worker
// has the host's lifetime, while address discovery is per-pair.
type hostObserver struct {
	server   *natprobe.Server
	reg      *natprobe.Registry
	stun     *natprobe.STUNList
	g        *life.Group
	net      hp.Network
	last     atomic.Pointer[[]netip.Addr]
	announce func(context.Context, AnnounceInfo) []netip.Addr
	dynamic  bool
}

func validateNoObserver(cfg HostConfig) error {
	if cfg.Base != nil || cfg.BasePort != 0 || cfg.PortCount != 0 || len(cfg.PublicAddrs) != 0 || len(cfg.Groups) != 0 || cfg.NoExtraReply || cfg.Announce != nil || cfg.Targets != TargetsBounded {
		return argumentError("observer", "NoObserver requires empty observer settings and bounded targets")
	}
	return nil
}

// stunRefresh is how long a stunDirectory uses the addresses of its servers.
const stunRefresh = 6 * time.Hour

// stunDirectory resolves the STUN servers of a host without observers when a
// pair needs them: nothing is looked up while nobody punches.
type stunDirectory struct {
	list  *natprobe.STUNList
	clock timeshim.Clock
	until atomic.Pointer[time.Time]
}

func newSTUNDirectory(cfg HostConfig) *stunDirectory {
	if !cfg.NoObserver || len(cfg.STUN) == 0 {
		return nil
	}
	return &stunDirectory{clock: cfg.Env.Clock,
		list: natprobe.NewSTUNList(natprobe.STUNListConfig{Servers: cfg.STUN, Lookup: cfg.Env.Net.LookupNetIP, Clock: cfg.Env.Clock, Logger: cfg.Env.Logger})}
}

// addrs is empty when no server resolves: the peers then report the global
// addresses of their own hosts only.
func (d *stunDirectory) addrs(ctx context.Context) []netip.AddrPort {
	now := d.clock.Now()
	if until := d.until.Load(); until == nil || !now.Before(*until) {
		_ = d.list.Refresh(ctx) // it logs, and keeps what it had
		if next := now.Add(stunRefresh); len(d.list.Addrs()) != 0 {
			d.until.Store(&next)
		}
	}
	return d.list.Addrs()
}

func startHostObserver(ctx context.Context, cfg HostConfig) (*hostObserver, error) {
	groups, err := observerGroups(cfg)
	if err != nil {
		return nil, err
	}
	o := &hostObserver{net: cfg.Env.Net, announce: cfg.Announce}
	if pe := life.Safe("observer.clock", func() { o.reg = natprobe.NewRegistry(natprobe.RegistryConfig{Clock: cfg.Env.Clock}) }); pe != nil {
		return nil, pe
	}
	extraSlots := cfg.Announce != nil && len(cfg.Groups) == 0
	o.server, err = natprobe.NewServer(natprobe.ServerConfig{
		Registry: o.reg, Groups: groups, Base: cfg.Base,
		BasePort: int(cfg.BasePort), PortCount: cfg.PortCount,
		WrapReplies: true, ExtraAddressSlots: extraSlots,
		NoExtraReply: cfg.NoExtraReply, Logger: cfg.Env.Logger,
		Listen: func(network string, ap netip.AddrPort) (net.PacketConn, error) {
			if err := life.Cause(ctx); err != nil {
				return nil, err
			}
			return cfg.Env.Net.ListenPacket(ctx, network, ap, "observer")
		},
	})
	if err != nil {
		return nil, errors.Join(argumentError("observer", "invalid observer configuration"), err)
	}
	if err := o.server.Start(); err != nil {
		if cause := life.Cause(ctx); cause != nil {
			return nil, cause
		}
		if ve, ok := errors.AsType[*protocol.ValidationError](err); ok {
			return nil, &hp.Error{Reason: ve.Reason, Detail: ve.Detail, Err: err}
		}
		if _, ok := errors.AsType[*life.PanicError](err); ok {
			return nil, &hp.Error{Reason: protocol.ReasonInternal, Detail: "observer", Err: err}
		}
		if udpsock.IsPortInUse(err) {
			err = errors.Join(hp.ErrLocalPortInUse, err)
		}
		return nil, &hp.Error{Reason: protocol.ReasonLocalPortBindFailed, Detail: "observer", Err: err}
	}
	o.g = life.New(context.Background())
	success := false
	defer func() {
		if !success {
			_ = o.close()
		}
	}()
	bound := o.server.Bound()
	for _, g := range groups {
		activeFamily := slices.ContainsFunc(bound, func(ap netip.AddrPort) bool { return ap.Addr().Is4() == g.Bind.Is4() })
		if activeFamily && g.Bind.IsUnspecified() && (len(g.Advertise) == 0 || g.Slots > len(g.Advertise) || extraSlots) {
			o.dynamic = true
			break
		}
	}
	if len(cfg.STUN) != 0 {
		o.stun = natprobe.NewSTUNList(natprobe.STUNListConfig{Servers: cfg.STUN, Lookup: cfg.Env.Net.LookupNetIP, Clock: cfg.Env.Clock, Logger: cfg.Env.Logger})
		// Unavailable third-party STUN servers are optional. Refresh keeps
		// the successful resolutions and schedules retries of an empty list.
		o.g.Go("observer.stun", o.stun.Run)
	}
	if _, _, err := o.spec(ctx); err != nil {
		return nil, err
	}
	success = true
	return o, nil
}

func observerGroups(cfg HostConfig) ([]natprobe.ObserverGroup, error) {
	if len(cfg.Groups) > 0 {
		if len(cfg.PublicAddrs) > 0 {
			return nil, argumentError("observer", "PublicAddrs and Groups are mutually exclusive")
		}
		return cfg.Groups, nil
	}
	main, other := netip.IPv4Unspecified(), netip.IPv6Unspecified()
	if cfg.Base != nil {
		if life.IsNil(cfg.Base) {
			return nil, argumentError("observer", "nil Base")
		}
		if err := life.Safe("observer.base.LocalAddr", func() { main = netaddr.Unmap(netaddr.AddrPortOf(cfg.Base.LocalAddr())).Addr() }); err != nil {
			return nil, err
		}
		if !main.IsValid() {
			return nil, argumentError("observer", "Base has no bound address")
		}
		if main.Is6() {
			other = netip.IPv4Unspecified()
		}
	}
	if len(cfg.PublicAddrs) > 2*protocol.MaxObservers {
		return nil, argumentError("observer", "too many advertised addresses")
	}
	groups := []natprobe.ObserverGroup{{Bind: main}, {Bind: other, Optional: true}}
	for _, addr := range cfg.PublicAddrs {
		a := addr.Unmap()
		if netaddr.ScopeOf(a) == netaddr.ScopeNone || a.Zone() != "" {
			return nil, argumentError("observer", "unusable PublicAddrs entry")
		}
		i := 0
		if a.Is4() != main.Is4() {
			i = 1
		}
		groups[i].Advertise = append(groups[i].Advertise, a)
	}
	return groups, nil
}

func (o *hostObserver) spec(ctx context.Context) (protocol.ProbeSpec, []netip.Addr, error) {
	if err := life.Cause(ctx); err != nil {
		return protocol.ProbeSpec{}, nil, err
	}
	var addrs []netip.Addr
	if o.dynamic {
		var ifs []net.Interface
		var ps [][]netip.Prefix
		var err error
		if pe := life.Safe("observer.interfaces", func() { ifs, ps, err = o.net.InterfaceAddrs() }); pe != nil {
			return protocol.ProbeSpec{}, nil, pe
		}
		if err != nil {
			return protocol.ProbeSpec{}, nil, err
		}
		live := hostaddr.Classify(ifs, ps)
		// Prefer a globally reachable address to a private candidate for
		// a wildcard group with only one free announcement slot.
		for _, kind := range []hostaddr.Kind{hostaddr.Public, hostaddr.LAN, hostaddr.Overlay} {
			for _, a := range live {
				if a.Up && a.Kind == kind && !netaddr.Unusable(a.Addr()) {
					addrs = append(addrs, a.Addr())
				}
			}
		}
	}
	if err := life.Cause(ctx); err != nil {
		return protocol.ProbeSpec{}, nil, err
	}
	spec := o.probeSpec(nil, addrs)
	// Keep only the announcements that fit the wire budget. Interface
	// discovery may return many addresses which no client will be sent.
	var announced []netip.Addr
	for _, obs := range spec.Observers {
		if a := obs.Addr.Addr(); !slices.Contains(announced, a) {
			announced = append(announced, a)
		}
	}
	o.last.Store(&announced)
	spec.STUN = o.stun.Addrs()
	return spec, addrs, nil
}

// peerSpec fills free slots with explicit addresses before dynamic ones.
func (o *hostObserver) peerSpec(ctx context.Context, spec protocol.ProbeSpec, dynamic []netip.Addr, peer Peer, role protocol.Role) protocol.ProbeSpec {
	var shared []netip.Addr
	for _, obs := range spec.Observers {
		if a := obs.Addr.Addr(); !slices.Contains(shared, a) {
			shared = append(shared, a)
		}
	}
	info := AnnounceInfo{PeerID: slices.Clone(peer.ID), Role: role, Shared: shared,
		PeerAddresses: peer.Addresses, ClientPublic: netaddr.Public(peer.Addresses.Client.Unmap())}
	candidates := o.announce(ctx, info)
	var explicit []netip.Addr
	for _, a := range candidates {
		a = a.Unmap().WithZone("")
		if netaddr.ScopeOf(a) != netaddr.ScopeNone && !slices.Contains(explicit, a) {
			explicit = append(explicit, a)
		}
	}
	spec.Observers = o.probeSpec(explicit, dynamic).Observers
	return spec
}

func (o *hostObserver) probeSpec(explicit, dynamic []netip.Addr) protocol.ProbeSpec {
	spec := o.server.ProbeSpecAt(explicit...)
	spec.Observers = o.server.AppendObservers(spec.Observers, explicit, dynamic)
	return spec
}

func (o *hostObserver) diagnose() HostDiag {
	d := HostDiag{Bound: o.server.Bound()}
	var addrs []netip.Addr
	if v := o.last.Load(); v != nil {
		addrs = *v
	}
	for _, obs := range o.probeSpec(nil, addrs).Observers {
		d.Announced = append(d.Announced, obs.Addr)
	}
	d.IPv6 = slices.ContainsFunc(d.Bound, func(a netip.AddrPort) bool { return a.Addr().Is6() })
	st := o.server.Stats()
	if st.SkippedGroups > 0 {
		d.Warnings = append(d.Warnings, fmt.Sprintf("%d optional observer groups unavailable", st.SkippedGroups))
	}
	if st.DeadListeners > 0 {
		d.Warnings = append(d.Warnings, fmt.Sprintf("%d observer listeners stopped", st.DeadListeners))
	}
	if st.WildcardMultiIP {
		d.Warnings = append(d.Warnings, "wildcard_multi_ip")
	}
	return d
}

func (o *hostObserver) close() error {
	return errors.Join(o.g.Close(-1), o.server.Close())
}
