package portmapper

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/djylb/holepunch/protocol"
)

// Claim names an opening across runs of a program: [Lease.Claim] returns it,
// and Request.Claim and [Mapper.Remove] accept it. The zero value names none.
// Claims can be compared and survive encoding/json. Whoever has the Claim of
// a PCP opening can remove that opening from this host, so do not publish it.
type Claim struct {
	Method  protocol.PortMapMethod `json:"method"`
	Network string                 `json:"network"`
	// Internal and External are the two ends of the opening.
	Internal netip.AddrPort `json:"internal"`
	External netip.AddrPort `json:"external"`
	// Gateway is the gateway that has the opening, invalid when UPnP found a
	// device without knowing the gateway.
	Gateway netip.Addr `json:"gateway"`
	// Local is the address of this host the opening was asked for from. It
	// differs from Internal's for another device.
	Local netip.Addr `json:"local"`
	// GatewayID is what was known of the gateway's identity.
	GatewayID GatewayID `json:"gatewayId"`
	// Description is what the UPnP gateway shows as the opening's name.
	Description string `json:"description"`
	// Nonce is the one PCP knows the opening by.
	Nonce [12]byte `json:"nonce"`
}

func (op *opening) claim() Claim {
	c := Claim{
		Method: op.info.Method, Network: op.to.port.proto.network(), Internal: op.info.Internal, External: op.info.External,
		Gateway: op.way.gw, Local: op.way.local, GatewayID: op.id,
	}
	op.live.sign(&c)
	return c
}

// fits reports whether the opening to asks for is the claimed one. A gateway
// that has it under another external port would give that port again.
func (c Claim) fits(way route, to target) bool {
	return c.Network == to.port.proto.network() && c.Internal == to.internal() && c.Gateway == way.gw && c.External.Port() == to.external
}

// replaced reports whether another router has the address of a PCP or NAT-PMP
// opening's gateway now. For UPnP the device's name counts too, which
// removeUPnP learns, and the gateway shows whose an opening is.
func (m *Mapper) replaced(c Claim, local netip.Addr) bool {
	return c.Method != protocol.PortMapUPnP && c.GatewayID.Same(GatewayID{MAC: m.neighbor(local, c.Gateway)}) == protocol.TriFalse
}

// target returns what the claimed opening opens.
func (c Claim) target() (target, error) {
	to := target{
		addr: c.Internal.Addr(), port: mappedPort{number: c.Internal.Port()}, external: c.External.Port(), exact: true,
		device: c.Local != c.Internal.Addr(), description: c.Description, claim: c,
	}
	switch c.Network {
	case "tcp":
		to.port.proto = tcp
	case "udp":
		to.port.proto = udp
	}
	if to.port.proto == 0 || to.port.number == 0 || to.external == 0 || !to.addr.IsValid() || to.addr.IsUnspecified() || !c.Local.IsValid() || c.Local.Is6() != to.addr.Is6() ||
		c.Method != protocol.PortMapUPnP && !c.Gateway.IsValid() {
		return target{}, errors.New("portmapper: invalid Claim")
	}
	return to, nil
}

// Remove removes the opening c names, which an earlier Lease left behind. It
// returns nil once the opening is known to be gone, and an error when the
// gateway cannot be asked, when it refuses, or when it does not show that the
// opening is the claimed one: the same internal address and port and, for
// UPnP, the same description. It asks nothing of a gateway whose [GatewayID]
// shows that it is another one. It works from another address of this host too,
// but many gateways then refuse. Remove takes up to Config.DiscoverTimeout
// plus twice Config.AttemptTimeout. It leaves alone what a Lease of this
// Mapper holds, and returns an error then.
func (m *Mapper) Remove(ctx context.Context, c Claim) error {
	return m.call(ctx, "portmapper.Remove", func(ctx context.Context) error {
		if m.holds(c) {
			return errHeld
		}
		tctx, cancel := context.WithTimeout(ctx, m.cfg.DiscoverTimeout+2*m.cfg.AttemptTimeout)
		defer cancel()
		err := m.removeClaim(tctx, c)
		if err != nil && ctx.Err() != nil {
			return m.ctxErr(ctx)
		}
		return err
	})
}

// holds reports whether removing the opening c names would take it from a
// Lease: a program may open its ports first and then remove what an earlier
// run left behind.
func (m *Mapper) holds(c Claim) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for l := range m.leases {
		if l.Claim().names(c) {
			return true
		}
	}
	return false
}

// names reports whether a gateway takes c and other for the same opening. PCP
// goes by the nonce, NAT-PMP has one opening per internal port, and UPnP goes by the
// external port.
func (c Claim) names(other Claim) bool {
	if c.Method != other.Method || c.Network != other.Network || c.Internal != other.Internal || c.Nonce != other.Nonce {
		return false
	}
	if c.Method == protocol.PortMapUPnP {
		return c.External.Port() == other.External.Port()
	}
	return c.Gateway == other.Gateway
}

func (m *Mapper) removeClaim(ctx context.Context, c Claim) error {
	to, err := c.target()
	if err != nil {
		return err
	}
	err = m.removeFrom(ctx, c, to, c.Local)
	if errors.Is(err, errNoSocket) { // no longer an address of this host
		if local, lerr := m.outbound(ctx, to.ipv6()); lerr == nil && local != c.Local {
			err = m.removeFrom(ctx, c, to, local)
		}
	}
	return err
}

// removeFrom has the address local of this host ask for the removal.
func (m *Mapper) removeFrom(ctx context.Context, c Claim, to target, local netip.Addr) error {
	way := route{local: local, gw: c.Gateway}
	server := netip.AddrPortFrom(way.gw, m.pcpPort)
	if m.replaced(c, local) {
		return errOtherGateway
	}
	switch c.Method {
	case protocol.PortMapPCP:
		return (&pcpMapping{open: m.openRequest, server: server, client: local, nonce: c.Nonce, to: to, external: c.External}).remove(ctx)
	case protocol.PortMapNATPMP:
		if to.addr != local {
			return fmt.Errorf("nat-pmp delete: %s is not this host's address any more", to.addr)
		}
		return (&natpmpMapping{open: m.openRequest, server: server, client: local, to: to}).remove(ctx)
	case protocol.PortMapUPnP:
		return m.removeUPnP(ctx, way, to, c.GatewayID)
	}
	return fmt.Errorf("portmapper: unknown method %q in the Claim", c.Method)
}

// removeUPnP looks for the claimed opening in every service of the gateway.
func (m *Mapper) removeUPnP(ctx context.Context, way route, to target, id GatewayID) error {
	other := func(udn string) bool {
		return id.Same(GatewayID{UDN: udn, MAC: m.neighbor(way.local, way.gw)}) == protocol.TriFalse
	}
	if to.ipv6() {
		p, udn, err := m.upnpProbe(ctx, way, to)
		if err != nil {
			return err
		}
		if other(udn) {
			return errOtherGateway
		}
		return (&pinhole{svc: p.services[0], to: to}).remove(ctx)
	}
	services, udn, err := m.upnpServices(ctx, way, false)
	if err != nil {
		return err
	}
	if other(udn) {
		return errOtherGateway
	}
	gone := false
	var errs multiError
	for _, svc := range services {
		um := &upnpMapping{svc: svc, to: to, shown: to.description, learned: true}
		held, err := svc.lookup(ctx, mappedPort{to.port.proto, to.external})
		switch {
		case upnpCode(err) == upnpErrNoEntry || err == nil && !um.toUs(held):
			gone = true // as far as this service knows
			continue
		case err == nil && !um.ours(held):
			return fmt.Errorf("upnp delete: %s has another description, %q", held.Internal, held.Description)
		case err == nil:
			if err = svc.deletePortMapping(ctx, to.external, to.port.proto); err == nil {
				return nil
			}
		}
		errs = append(errs, err)
	}
	if gone {
		return nil // the other services are not in use
	}
	return errs
}
