package portmapper

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/protocol"
)

// UPnP IGD: discovery (ssdp.go), then the description and SOAP control of
// the WAN connection services (upnpsoap.go).

const (
	upnpMappingDescription = "holepunch"
	upnpErrAction          = 401 // Invalid Action
	upnpErrArgs            = 402 // Invalid Args
	upnpErrFailed          = 501 // Action Failed
	upnpErrNotImplemented  = 602 // Optional Action Not Implemented
	upnpErrIndex           = 713 // SpecifiedArrayIndexInvalid
	upnpErrNoEntry         = 714 // NoSuchEntryInArray
	upnpErrConflict        = 718 // ConflictInMappingEntry
	upnpErrPermanent       = 725 // OnlyPermanentLeasesSupported
)

// upnpProbe is a discovered IGD with at least one service that can open the
// target. Probing has no effect on the gateway.
type upnpProbe struct {
	services []*soapService // preference order, starting with the probed one
	external netip.Addr     // external address reported by services[0]; IPv4 only
}

// upnpProbe discovers the gateway's IGD for to. An IPv6 opening is asked for
// over IPv6 first, because gateways compare the client's address with the
// one to open, and over IPv4 when no IGD answers there.
func (m *Mapper) upnpProbe(ctx context.Context, way route, to target) (*upnpProbe, error) {
	if !to.ipv6() {
		return m.upnpDiscover(ctx, way, false)
	}
	half, cancel := context.WithTimeout(ctx, m.cfg.AttemptTimeout/2)
	p, err := m.upnpDiscover(half, way, true)
	cancel()
	if err == nil {
		return p, nil
	}
	errs := append(make(multiError, 0, 2), err)
	var way4 route
	if way4.local, err = m.outbound(ctx, false); err == nil {
		way4.gw, _ = m.lookupGateway(ctx, way4.local) // multicast may still find it
		if p, err = m.upnpDiscover(ctx, way4, true); err == nil {
			return p, nil
		}
	}
	return nil, append(errs, err)
}

// upnpServices finds the IGD's services that open IPv4 ports, or those for an
// IPv6 firewall: at least one.
func (m *Mapper) upnpServices(ctx context.Context, way route, ipv6 bool) ([]*soapService, error) {
	hc := m.upnpClient(way.local)
	loc, err := ssdpSearch(ctx, m.openRequest, way, m.ssdpPort, m.ssdpMulticast)
	if err != nil {
		return nil, err
	}
	desc, err := fetchDescription(ctx, hc, loc)
	if err != nil {
		return nil, err
	}
	wanted := []string{urnWANIP2, urnWANIP1, urnWANPPP1}
	if ipv6 {
		wanted = []string{urnFirewall6}
	}
	services, err := wanServices(desc, loc, hc, wanted...)
	if err != nil {
		return nil, err
	}
	if len(services) == 0 {
		return nil, because(ErrNoService, fmt.Errorf("upnp: %s has none of the services %s", loc, strings.Join(wanted, ", ")))
	}
	return services, nil
}

func (m *Mapper) upnpDiscover(ctx context.Context, way route, ipv6 bool) (*upnpProbe, error) {
	services, err := m.upnpServices(ctx, way, ipv6)
	if err != nil {
		return nil, err
	}
	if ipv6 {
		if err := services[0].pinholesAllowed(ctx); err != nil {
			return nil, err
		}
		return &upnpProbe{services: services[:1]}, nil
	}
	var errs multiError
	for i, svc := range services {
		ext, err := upnpExternal(ctx, svc)
		if err != nil {
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		return &upnpProbe{services: services[i:], external: ext}, nil
	}
	return nil, fmt.Errorf("upnp: no service reports an external address: %w", errs)
}

func upnpExternal(ctx context.Context, svc *soapService) (netip.Addr, error) {
	s, err := svc.externalIP(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		if a = a.Unmap(); a.Is4() && !a.IsUnspecified() {
			return a, nil
		}
	}
	return netip.Addr{}, because(ErrNoAddress, fmt.Errorf("upnp: unusable external address %q", s))
}

// upnpMapping is one live UPnP port mapping, owned by its lease.
type upnpMapping struct {
	svc      *soapService
	client   netip.Addr
	port     mappedPort
	external uint16
	lease    uint32 // seconds; 0 is a permanent mapping
}

// create is the probe's creator: it adds a mapping for to. It tries the
// services in order. On each it asks for the suggested external
// port (IGD2 lets the gateway pick another free one), falls back to
// a permanent mapping when the gateway only supports those, and after a port
// conflict retries once with a random external port. It never returns an
// orphan: without knowing whether the gateway created a mapping whose answer
// was lost, a delete could remove another host's mapping on that port, so
// the lease bounds what is left.
func (p *upnpProbe) create(ctx context.Context, to target, lease time.Duration) (liveMapping, protocol.PortMappingInfo, remover, error) {
	if err := faultinject.Point(pointMap); err != nil {
		return nil, protocol.PortMappingInfo{}, nil, err
	}
	if to.ipv6() {
		return createPinhole(ctx, p.services[0], to, lease)
	}
	var errs multiError
	for i, svc := range p.services {
		ext := p.external
		if i > 0 {
			var err error
			if ext, err = upnpExternal(ctx, svc); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		um := &upnpMapping{svc: svc, client: to.addr, port: to.port, lease: uint32(lease / time.Second)}
		err := um.add(ctx, to.external)
		if upnpCode(err) == upnpErrConflict {
			err = um.add(ctx, randomPort())
		}
		if err != nil {
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		info := protocol.PortMappingInfo{
			Method:   protocol.PortMapUPnP,
			External: netip.AddrPortFrom(ext, um.external),
			Internal: to.internal(),
			Lease:    time.Duration(um.lease) * time.Second,
		}
		return um, info, nil, nil
	}
	return nil, protocol.PortMappingInfo{}, nil, fmt.Errorf("upnp: %w", errs)
}

// add creates the mapping with external port ext and records the external
// port and lease the gateway accepted.
func (um *upnpMapping) add(ctx context.Context, ext uint16) error {
	for {
		var err error
		got := ext
		if um.svc.anyPort() {
			got, err = um.svc.addAnyPortMapping(ctx, ext, um.port, um.client.String(), um.lease)
		} else {
			err = um.svc.addPortMapping(ctx, ext, um.port, um.client.String(), um.lease)
		}
		if err != nil && um.lease != 0 && upnpCode(err) == upnpErrPermanent {
			um.lease = 0 // only permanent mappings: release still deletes it
			continue
		}
		if err == nil && got == 0 {
			err = errors.New("upnp: gateway reserved external port 0")
		}
		if err == nil {
			um.external = got
		}
		return err
	}
}

func (um *upnpMapping) renew(ctx context.Context) (netip.AddrPort, time.Duration, error) {
	err := um.svc.addPortMapping(ctx, um.external, um.port, um.client.String(), um.lease)
	var ext netip.Addr
	if err == nil {
		ext, err = upnpExternal(ctx, um.svc) // it may have changed
	}
	if err != nil {
		return netip.AddrPort{}, 0, fmt.Errorf("upnp renew: %w", err)
	}
	return netip.AddrPortFrom(ext, um.external), time.Duration(um.lease) * time.Second, nil
}

func (um *upnpMapping) remove(ctx context.Context) error {
	if err := um.svc.deletePortMapping(ctx, um.external, um.port.proto); err != nil {
		return fmt.Errorf("upnp delete: %w", err)
	}
	return nil
}

// randomPort returns a random port in [16384, 65535] for a retry after a
// port conflict.
func randomPort() uint16 {
	return uint16(16384 + rand.IntN(65536-16384))
}
