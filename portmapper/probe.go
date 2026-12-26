package portmapper

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// Gateway is what [Mapper.Probe] learned.
type Gateway struct {
	// Local is the address of this host the gateway was asked from.
	Local netip.Addr
	// Addr is the default gateway for Local, invalid when none was found.
	// UPnP may work even then.
	Addr netip.Addr
	// ID is what tells the router from others at the same address, as far as
	// it is known: the UDN if the router answered UPnP.
	ID GatewayID
	// Methods has one entry per method, the preferred one first.
	Methods []MethodStatus
}

// MethodStatus tells whether a gateway answers a method.
type MethodStatus struct {
	Method protocol.PortMapMethod
	// External is the external address the gateway reports. It is invalid
	// for PCP, which tells it only together with an opening, for IPv6
	// addresses, which are not translated, and when Err is set.
	External netip.Addr
	// Err says why the method does not work. It matches ErrNoAnswer,
	// ErrRefused, ErrDisabled, ErrNoService, ErrAddressFamily, ErrNoAddress or
	// ErrNoGateway where that much is clear.
	Err error
}

// Probe asks which methods the gateway for the local address answers, without
// opening anything or changing anything there. An unspecified address stands
// for this host's outbound IPv4 address. A method that answers may still
// refuse a particular opening. The error is for a Probe that could not ask;
// what the gateway did is in the result. Probe returns within
// Config.DiscoverTimeout plus Config.AttemptTimeout.
func (m *Mapper) Probe(ctx context.Context, local netip.Addr) (Gateway, error) {
	var found Gateway
	err := m.call(ctx, "portmapper.Probe", func(ctx context.Context) error {
		way, to, gwErr, err := m.locateLocal(ctx, local)
		if err != nil {
			return err
		}
		found = Gateway{Local: way.local, Addr: way.gw}
		found.Methods, found.ID.UDN, err = m.probe(ctx, way, to, gwErr, preference[:])
		found.ID.MAC = m.neighbor(way.local, way.gw) // known now if the gateway is there
		return err
	})
	if err != nil {
		return Gateway{}, err
	}
	return found, nil
}

// locateLocal is locate for an address without a port.
func (m *Mapper) locateLocal(ctx context.Context, local netip.Addr) (way route, to target, gwErr, err error) {
	if !local.IsValid() {
		return route{}, target{}, nil, errors.New("portmapper: invalid local address")
	}
	to.addr = local.Unmap().WithZone("")
	way, gwErr, err = m.locate(ctx, &to)
	return way, to, gwErr, err
}

// probe asks the gateway about all methods at once. udn is the UPnP device's
// name if that is one of them and answered.
func (m *Mapper) probe(ctx context.Context, way route, to target, gwErr error, methods []protocol.PortMapMethod) (out []MethodStatus, udn string, err error) {
	type result struct {
		status MethodStatus
		udn    string
		index  int
	}
	results := make(chan result, len(methods))
	for i, method := range methods {
		if !m.g.Go("portmap.probe", func(context.Context) {
			r := result{index: i, status: MethodStatus{Method: method}}
			if perr := life.Safe("portmap.probe", func() { r.status.External, r.udn, r.status.Err = m.probeMethod(ctx, method, way, to, gwErr) }); perr != nil {
				r.status.External, r.status.Err = netip.Addr{}, fmt.Errorf("%s: %w", method, perr)
			}
			results <- r
		}) {
			return nil, "", errMapperClosed
		}
	}
	out = make([]MethodStatus, len(methods))
	for range methods {
		select {
		case r := <-results:
			out[r.index] = r.status
			udn = cmp.Or(udn, r.udn)
		case <-ctx.Done():
			return nil, "", m.ctxErr(ctx)
		}
	}
	if ctx.Err() != nil {
		return nil, "", m.ctxErr(ctx)
	}
	return out, udn, nil
}

func (m *Mapper) probeMethod(ctx context.Context, method protocol.PortMapMethod, way route, to target, gwErr error) (external netip.Addr, udn string, err error) {
	ctx, cancel := context.WithTimeout(ctx, m.cfg.AttemptTimeout)
	defer cancel()
	if method == protocol.PortMapUPnP {
		p, udn, err := m.upnpProbe(ctx, way, to)
		if err != nil {
			return netip.Addr{}, udn, err
		}
		return p.external, udn, nil
	}
	if method == protocol.PortMapNATPMP && to.ipv6() {
		return netip.Addr{}, "", because(ErrAddressFamily, errors.New("nat-pmp: IPv4 only"))
	}
	if gwErr != nil {
		return netip.Addr{}, "", fmt.Errorf("%s: %w", method, gwErr)
	}
	server := netip.AddrPortFrom(way.gw, m.pcpPort)
	if method == protocol.PortMapPCP {
		return netip.Addr{}, "", pcpAnnounce(ctx, m.openRequest, server, way.local)
	}
	p, err := natpmpDiscover(ctx, m.openRequest, server, way.local)
	if err != nil {
		return netip.Addr{}, "", err
	}
	return p.external, "", nil
}
