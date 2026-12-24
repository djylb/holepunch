package portmapper

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/djylb/holepunch/protocol"
)

// UPnP WANIPv6FirewallControl:1: openings ("pinholes") in the IPv6 firewall
// of an IGD2. They are named by an ID the gateway assigns.

const urnFirewall6 = "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1"

// pinholesAllowed asks for the state of the firewall. An opening in a
// firewall that is off, or that does not accept them, means nothing.
func (s *soapService) pinholesAllowed(ctx context.Context) error {
	out, err := s.call(ctx, "GetFirewallStatus", nil)
	if err != nil {
		return err
	}
	if upnpFalse(out["FirewallEnabled"]) {
		return because(ErrDisabled, errors.New("upnp: the gateway's IPv6 firewall is off"))
	}
	if upnpFalse(out["InboundPinholeAllowed"]) {
		return because(ErrDisabled, errors.New("upnp: the gateway does not allow IPv6 openings"))
	}
	return nil
}

func upnpFalse(s string) bool {
	s = strings.TrimSpace(s)
	return s == "0" || strings.EqualFold(s, "false") || strings.EqualFold(s, "no")
}

// pinhole is one live opening, owned by its lease.
type pinhole struct {
	svc   *soapService
	id    string
	to    target
	lease uint32 // seconds
}

// createPinhole opens to for any remote address. It returns no orphan: an
// opening whose answer was lost has no known ID, and the lease bounds it.
func createPinhole(ctx context.Context, svc *soapService, to target, lease time.Duration) (liveMapping, protocol.PortMappingInfo, remover, error) {
	p := &pinhole{svc: svc, to: to, lease: uint32(lease / time.Second)}
	if err := p.add(ctx, p.lease); err != nil {
		return nil, protocol.PortMappingInfo{}, nil, err
	}
	return p, protocol.PortMappingInfo{
		Method:   protocol.PortMapUPnP,
		External: to.internal(),
		Internal: to.internal(),
		Lease:    time.Duration(p.lease) * time.Second,
	}, nil, nil
}

// add asks for the opening. The gateway returns the one it has for the same
// target, with the new lease, or makes it.
func (p *pinhole) add(ctx context.Context, lease uint32) error {
	out, err := p.svc.call(ctx, "AddPinhole", [][2]string{
		{"RemoteHost", ""},
		{"RemotePort", "0"},
		{"InternalClient", p.to.addr.String()},
		{"InternalPort", strconv.Itoa(int(p.to.port.number))},
		{"Protocol", strconv.Itoa(int(p.to.port.proto))},
		{"LeaseTime", strconv.FormatUint(uint64(lease), 10)},
	})
	if err != nil {
		return err
	}
	id := strings.TrimSpace(out["UniqueID"])
	if _, err := strconv.ParseUint(id, 10, 16); err != nil {
		return fmt.Errorf("upnp: AddPinhole: bad UniqueID %q", id)
	}
	p.id = id
	return nil
}

// renew adds the opening again instead of naming its ID in UpdatePinhole: a
// gateway that restarted may have given the ID to somebody else's opening,
// and there is no action that tells whose it is.
func (p *pinhole) renew(ctx context.Context) (netip.AddrPort, time.Duration, error) {
	if err := p.add(ctx, p.lease); err != nil {
		return netip.AddrPort{}, 0, fmt.Errorf("upnp renew: %w", err)
	}
	return p.to.internal(), time.Duration(p.lease) * time.Second, nil
}

func (*pinhole) sign(*Claim) {} // the gateway finds it by the target

// remove first learns the current ID, for the same reason. The short lease
// bounds what is left when the delete fails.
func (p *pinhole) remove(ctx context.Context) error {
	err := p.add(ctx, uint32(minLease/time.Second))
	if err == nil {
		_, err = p.svc.call(ctx, "DeletePinhole", [][2]string{{"UniqueID", p.id}})
	}
	if err != nil {
		return fmt.Errorf("upnp delete: %w", err)
	}
	return nil
}
