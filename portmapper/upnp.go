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
// one to open, and over IPv4 when no IGD answers there. The device's name
// comes with an error too, if known.
func (m *Mapper) upnpProbe(ctx context.Context, way route, to target) (p upnpProbe, udn string, err error) {
	if !to.ipv6() {
		return m.upnpDiscover(ctx, way, false)
	}
	half, cancel := context.WithTimeout(ctx, m.cfg.AttemptTimeout/2)
	p, udn, err = m.upnpDiscover(half, way, true)
	cancel()
	if err == nil {
		return p, udn, nil
	}
	errs := append(make(multiError, 0, 2), err)
	var way4 route
	if way4.local, err = m.outbound(ctx, false); err == nil {
		way4.gw, _ = m.lookupGateway(ctx, way4.local) // multicast may still find it
		if p, udn, err = m.upnpDiscover(ctx, way4, true); err == nil {
			return p, udn, nil
		}
	}
	return upnpProbe{}, udn, append(errs, err)
}

// upnpServices finds the IGD's services that open IPv4 ports, or those for an
// IPv6 firewall: at least one. The device's name comes with an error too, if
// known.
func (m *Mapper) upnpServices(ctx context.Context, way route, ipv6 bool) (services []*soapService, udn string, err error) {
	hc := m.upnpClient(way.local)
	loc, boot, err := ssdpSearch(ctx, m.openRequest, way, m.ssdpPort, m.ssdpMulticast)
	if err != nil {
		return nil, "", err
	}
	if device, err := netip.ParseAddr(loc.Hostname()); err == nil {
		m.booted(device, boot)
	}
	desc, err := fetchDescription(ctx, hc, loc)
	if err != nil {
		return nil, "", err
	}
	udn = parseUDN(desc.Device.UDN)
	wanted := []string{urnWANIP2, urnWANIP1, urnWANPPP1}
	if ipv6 {
		wanted = []string{urnFirewall6}
	}
	if services, err = wanServices(desc, loc, hc, wanted...); err != nil {
		return nil, udn, err
	}
	if len(services) == 0 {
		return nil, udn, because(ErrNoService, fmt.Errorf("upnp: %s has none of the services %s", loc, strings.Join(wanted, ", ")))
	}
	return services, udn, nil
}

func (m *Mapper) upnpDiscover(ctx context.Context, way route, ipv6 bool) (upnpProbe, string, error) {
	services, udn, err := m.upnpServices(ctx, way, ipv6)
	if err != nil {
		return upnpProbe{}, udn, err
	}
	if ipv6 {
		if err := services[0].pinholesAllowed(ctx); err != nil {
			return upnpProbe{}, udn, err
		}
		return upnpProbe{services: services[:1]}, udn, nil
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
		return upnpProbe{services: services[i:], external: ext}, udn, nil
	}
	return upnpProbe{}, udn, fmt.Errorf("upnp: no service reports an external address: %w", errs)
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
	to       target
	shown    string // the description as the gateway shows it, if learned
	lease    uint32 // seconds; 0 is a permanent mapping
	external uint16
	learned  bool
}

// create is the probe's creator: it adds a mapping for to. It tries the
// services in order. On each it asks for the suggested external
// port (IGD2 lets the gateway pick another free one), falls back to
// a permanent mapping when the gateway only supports those, and when somebody
// else has the port retries once with a random one. It never returns an
// orphan: without knowing whether the gateway created a mapping whose answer
// was lost, a delete could remove another host's mapping on that port, so
// the lease bounds what is left.
func (p upnpProbe) create(ctx context.Context, to target, lease time.Duration) (liveMapping, protocol.PortMappingInfo, remover, error) {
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
		um := &upnpMapping{svc: svc, to: to, lease: uint32(lease / time.Second)}
		if to.claim.Method == protocol.PortMapUPnP {
			um.shown, um.learned = to.claim.Description, true
		}
		err := um.take(ctx, to.external)
		if isTaken(err) && !to.exact {
			err = um.take(ctx, randomPort())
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

// ours reports whether held, a mapping on the external port of um, is this
// one. A gateway may cut the description or replace it.
func (um *upnpMapping) ours(held Mapping) bool {
	return um.toUs(held) && (um.learned && held.Description == um.shown ||
		held.Description != "" && strings.HasPrefix(um.to.description, held.Description))
}

// toUs reports whether held leads to the target. Of a gateway that names
// devices instead of their addresses only the port can be compared.
func (um *upnpMapping) toUs(held Mapping) bool {
	return held.Internal.Port() == um.to.port.number && (held.Internal.Addr() == um.to.addr || !held.Internal.Addr().IsValid())
}

// holder finds out whether somebody else has the external port ext: some
// gateways let one host overwrite the mapping of another. A gateway that
// cannot tell, or does not have the port, is no error.
func (um *upnpMapping) holder(ctx context.Context, ext uint16) (held Mapping, other bool, err error) {
	held, err = um.svc.lookup(ctx, mappedPort{um.to.port.proto, ext})
	switch {
	case err == nil:
		return held, !um.ours(held), nil
	case upnpCode(err) != 0:
		return Mapping{}, false, nil
	}
	return Mapping{}, false, err
}

// take opens the external port ext, or on IGD2 another one the gateway picks
// instead, and learns how the gateway shows the
// mapping. It fails with a PortTakenError when ext is somebody else's.
func (um *upnpMapping) take(ctx context.Context, ext uint16) error {
	held, other, err := um.holder(ctx, ext)
	if err != nil {
		return err
	}
	if other {
		return &PortTakenError{Port: ext, Holder: held}
	}
	if err := um.add(ctx, ext, um.svc.anyPort() && !um.to.exact); err != nil {
		return err
	}
	if held, err := um.svc.lookup(ctx, mappedPort{um.to.port.proto, um.external}); err == nil && um.toUs(held) {
		um.shown, um.learned = held.Description, true
	}
	return nil
}

// add creates or renews the mapping with external port ext and records the
// external port and lease the gateway accepted. With pick the gateway may
// choose another port.
func (um *upnpMapping) add(ctx context.Context, ext uint16, pick bool) error {
	asked := um.lease
	for {
		var err error
		got := ext
		if pick {
			got, err = um.svc.addAnyPortMapping(ctx, ext, um.to, um.lease)
		} else {
			err = um.svc.addPortMapping(ctx, ext, um.to, um.lease)
		}
		if code := upnpCode(err); um.lease != 0 && (code == upnpErrPermanent || code == upnpErrArgs) {
			// Only permanent mappings: release still deletes it. Gateways
			// from before that error code call the lease an invalid argument.
			um.lease = 0
			continue
		}
		if err != nil {
			um.lease = asked
		}
		if upnpCode(err) == upnpErrConflict {
			return &PortTakenError{Port: ext}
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
	held, other, err := um.holder(ctx, um.external)
	if err == nil && other {
		err = &PortTakenError{Port: um.external, Holder: held}
	}
	if err == nil {
		err = um.add(ctx, um.external, false)
	}
	var ext netip.Addr
	if err == nil {
		ext, err = upnpExternal(ctx, um.svc) // it may have changed
	}
	if err != nil {
		return netip.AddrPort{}, 0, fmt.Errorf("upnp renew: %w", err)
	}
	return netip.AddrPortFrom(ext, um.external), time.Duration(um.lease) * time.Second, nil
}

func (um *upnpMapping) sign(c *Claim) {
	if c.Description = um.to.description; um.learned {
		c.Description = um.shown
	}
}

// remove deletes the mapping unless the gateway shows another one in its
// place.
func (um *upnpMapping) remove(ctx context.Context) error {
	held, other, err := um.holder(ctx, um.external)
	if err == nil && other {
		err = fmt.Errorf("external port %d is now that of %s %q", um.external, held.Internal, held.Description)
	}
	if err == nil {
		err = um.svc.deletePortMapping(ctx, um.external, um.to.port.proto)
	}
	if err != nil {
		return fmt.Errorf("upnp delete: %w", err)
	}
	return nil
}

// randomPort returns a random port in [16384, 65535] for a retry after a
// port conflict.
func randomPort() uint16 {
	return uint16(16384 + rand.IntN(65536-16384))
}
