package portmapper

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Bounds of List.
const (
	maxListed      = 1024
	maxDescription = 256 // bytes kept of a description
	listTimeout    = 15 * time.Second
)

// Mapping is a port mapping of the gateway, whoever made it. Everything in it
// comes from the gateway or from another host behind it: show it as text and
// trust none of it.
type Mapping struct {
	// Network is "tcp" or "udp".
	Network string
	// ExternalPort is the port at the gateway's external address.
	ExternalPort uint16
	// Internal is the address and port behind the gateway. The address is
	// invalid when the gateway names the device in another way.
	Internal netip.AddrPort
	// Description is what the owner called it, cut to 256 bytes.
	Description string
	// Remaining is the time left. Zero means that the mapping is permanent, or
	// that the gateway does not tell.
	Remaining time.Duration
}

// List returns the port mappings of the gateway for the local address, an
// address as for [Mapper.Probe]. Only UPnP can list them, and not the
// openings of an IPv6 firewall: when the gateway has other methods only, the
// error matches ErrNoList. Some gateways leave out what was opened with
// another method or by hand.
//
// A list that broke off comes with the error that ended it. List returns at
// most 1024 mappings, and within Config.DiscoverTimeout plus 15 s.
func (m *Mapper) List(ctx context.Context, local netip.Addr) (list []Mapping, err error) {
	err = m.call(ctx, "portmapper.List", func(ctx context.Context) error {
		way, to, gwErr, err := m.locateLocal(ctx, local)
		if err != nil {
			return err
		}
		if to.ipv6() {
			return because(ErrNoList, errors.New("upnp: the openings of an IPv6 firewall cannot be listed"))
		}
		ctx, cancel := context.WithTimeout(ctx, listTimeout)
		defer cancel()
		pctx, pcancel := context.WithTimeout(ctx, m.cfg.AttemptTimeout)
		defer pcancel()
		svc, err := m.upnpService(pctx, way)
		if err != nil {
			others, _, perr := m.probe(ctx, way, to, gwErr, preference[:2])
			if perr != nil {
				return perr
			}
			for _, s := range others {
				if s.Err == nil {
					return because(ErrNoList, fmt.Errorf("%s cannot list mappings: %w", s.Method, err))
				}
			}
			return err
		}
		list, err = svc.list(ctx, m.cfg.AttemptTimeout)
		if err != nil && ctx.Err() != nil && m.g.Context().Err() != nil {
			err = errMapperClosed
		}
		return err
	})
	return list, err
}

// upnpService finds the service that keeps the gateway's mappings. It need
// not know an external address, which is missing while the uplink is down.
func (m *Mapper) upnpService(ctx context.Context, way route) (*soapService, error) {
	services, _, err := m.upnpServices(ctx, way, false)
	if err != nil {
		return nil, err
	}
	for _, svc := range services {
		if _, err := upnpExternal(ctx, svc); err == nil {
			return svc, nil
		}
	}
	return services[0], nil
}

// list reads the entries one by one, for there is no other way before IGD2.
func (s *soapService) list(ctx context.Context, each time.Duration) ([]Mapping, error) {
	type key struct {
		remote string
		port   mappedPort
	}
	var list []Mapping
	seen := make(map[key]bool)
	repeated := false
	for i := range maxListed {
		rctx, cancel := context.WithTimeout(ctx, each)
		out, err := s.call(rctx, "GetGenericPortMappingEntry", [][2]string{{"NewPortMappingIndex", strconv.Itoa(i)}})
		cancel()
		if err != nil {
			switch code := upnpCode(err); {
			case code == upnpErrIndex || code == upnpErrNoEntry:
				return list, nil
			case i > 0 && (code == upnpErrArgs || code == upnpErrFailed):
				return list, nil // how other gateways say that there are no more
			case i == 0 && errors.Is(err, ErrNoService):
				return nil, because(ErrNoList, err)
			}
			return list, err
		}
		port, ok := parsePort(out["NewExternalPort"], out["NewProtocol"])
		if !ok {
			continue
		}
		// An entry comes again when another one was added meanwhile. Two in a
		// row come from a gateway that does not heed the index.
		k := key{strings.TrimSpace(out["NewRemoteHost"]), port}
		if seen[k] {
			if repeated {
				return list, nil
			}
			repeated = true
			continue
		}
		seen[k], repeated = true, false
		list = append(list, portMapping(port, out))
	}
	return list, fmt.Errorf("upnp: more than %d mappings", maxListed)
}

// lookup returns the mapping on an external port. Without one the error has
// the code upnpErrNoEntry.
func (s *soapService) lookup(ctx context.Context, port mappedPort) (Mapping, error) {
	out, err := s.call(ctx, "GetSpecificPortMappingEntry", [][2]string{
		{"NewRemoteHost", ""},
		{"NewExternalPort", strconv.Itoa(int(port.number))},
		{"NewProtocol", port.proto.String()},
	})
	if err != nil {
		return Mapping{}, err
	}
	return portMapping(port, out), nil
}

func parsePort(number, proto string) (p mappedPort, ok bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(number), 10, 16)
	p.number = uint16(n)
	switch strings.ToUpper(strings.TrimSpace(proto)) {
	case "TCP":
		p.proto = tcp
	case "UDP":
		p.proto = udp
	default:
		return p, false
	}
	return p, err == nil
}

// portMapping reads an entry's arguments. What cannot be read stays zero.
func portMapping(external mappedPort, out map[string]string) Mapping {
	client, _ := netip.ParseAddr(strings.TrimSpace(out["NewInternalClient"]))
	port, _ := strconv.ParseUint(strings.TrimSpace(out["NewInternalPort"]), 10, 16)
	lease, _ := strconv.ParseUint(strings.TrimSpace(out["NewLeaseDuration"]), 10, 32)
	desc := strings.TrimSpace(out["NewPortMappingDescription"])
	return Mapping{
		Network:      external.proto.network(),
		ExternalPort: external.number,
		Internal:     netip.AddrPortFrom(client.Unmap(), uint16(port)),
		Description:  strings.ToValidUTF8(desc[:min(len(desc), maxDescription)], ""),
		Remaining:    time.Duration(lease) * time.Second,
	}
}

// network is the transport's name in package net.
func (p transport) network() string { return strings.ToLower(p.String()) }
