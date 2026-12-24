package portmapper

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/protocol"
)

// NAT-PMP wire format (RFC 6886). It is implemented here rather than with
// go-nat-pmp, which cannot be cancelled by a context, retries for up to a
// minute on its own schedule, hard-codes port 5351 and opens its own sockets
// (every socket of a Mapper comes from Config.Network).
const (
	natpmpVersion    = 0 // also what a NAT-PMP-only server answers a PCP request with
	natpmpOpExternal = 0
	natpmpOpMapUDP   = 1
	natpmpOpMapTCP   = 2
	natpmpOpReply    = 128
	natpmpExtRespLen = 12
	natpmpMapRespLen = 16
)

var natpmpResultNames = [...]string{
	"success", "unsupported version", "not authorized", "network failure", "out of resources", "unsupported opcode",
}

// natpmpError is the error of result code in the answer to opcode op.
func natpmpError(op byte, code uint16) error {
	reason := ErrRefused
	switch {
	case code == 1:
		return errNATPMPUnsupported
	case code == 2 && op == natpmpOpExternal: // there is nothing else to refuse (RFC 6886, section 3.5)
		reason = ErrDisabled
	case code == 3:
		reason = ErrNoAddress
	case code == 5:
		reason = ErrNoService
	}
	if int(code) < len(natpmpResultNames) {
		return because(reason, fmt.Errorf("nat-pmp: gateway answered %q", natpmpResultNames[code]))
	}
	return because(reason, fmt.Errorf("nat-pmp: gateway answered result %d", code))
}

// natpmpHeader checks the common answer header. ok=false means b does not
// answer opcode op. Callers check the length of the opcode-specific payload.
func natpmpHeader(b []byte, op byte) (ok bool, err error) {
	if len(b) >= 2 && b[0] != natpmpVersion && b[1] >= natpmpOpReply {
		return false, errNATPMPUnsupported // for example a PCP server's UNSUPP_VERSION
	}
	if len(b) < 4 || b[0] != natpmpVersion || b[1] != natpmpOpReply+op {
		return false, nil
	}
	if code := binary.BigEndian.Uint16(b[2:4]); code != 0 {
		return false, natpmpError(op, code)
	}
	return true, nil
}

func buildNATPMPExternal() []byte { return []byte{natpmpVersion, natpmpOpExternal} }

func parseNATPMPExternal(b []byte) (netip.Addr, bool, error) {
	ok, err := natpmpHeader(b, natpmpOpExternal)
	if !ok || err != nil || len(b) < natpmpExtRespLen {
		return netip.Addr{}, false, err
	}
	return netip.AddrFrom4([4]byte(b[8:12])), true, nil
}

func (p transport) natpmpOpcode() byte {
	if p == tcp {
		return natpmpOpMapTCP
	}
	return natpmpOpMapUDP
}

func buildNATPMPMap(port mappedPort, suggestedPort uint16, lifetime uint32) []byte {
	pkt := make([]byte, 12)
	pkt[0] = natpmpVersion
	pkt[1] = port.proto.natpmpOpcode()
	binary.BigEndian.PutUint16(pkt[4:6], port.number)
	binary.BigEndian.PutUint16(pkt[6:8], suggestedPort)
	binary.BigEndian.PutUint32(pkt[8:12], lifetime)
	return pkt
}

// parseNATPMPMap returns the mapped external port and the granted lifetime
// from the answer to a map request for port.
func parseNATPMPMap(b []byte, port mappedPort) (external uint16, lifetime uint32, ok bool, err error) {
	ok, err = natpmpHeader(b, port.proto.natpmpOpcode())
	if !ok || err != nil || len(b) < natpmpMapRespLen {
		return 0, 0, false, err
	}
	if binary.BigEndian.Uint16(b[8:10]) != port.number {
		return 0, 0, false, nil
	}
	return binary.BigEndian.Uint16(b[10:12]), binary.BigEndian.Uint32(b[12:16]), true, nil
}

// natpmpProbe is a gateway that answered the external address request, the
// side-effect-free check that runs in parallel with PCP.
type natpmpProbe struct {
	open     opener
	server   netip.AddrPort
	client   netip.Addr // the address requests are sent from
	external netip.Addr
}

func natpmpDiscover(ctx context.Context, open opener, server netip.AddrPort, client netip.Addr) (*natpmpProbe, error) {
	ext, err := natpmpExternal(ctx, open, server, client)
	if err != nil {
		return nil, fmt.Errorf("nat-pmp: %w", err)
	}
	return &natpmpProbe{open: open, server: server, client: client, external: ext}, nil
}

// natpmpExternal asks the gateway for its external address.
func natpmpExternal(ctx context.Context, open opener, server netip.AddrPort, client netip.Addr) (ext netip.Addr, err error) {
	c, err := open(ctx, client)
	if err != nil {
		return ext, err
	}
	defer c.Close()
	_, err = c.exchange(ctx, server, buildNATPMPExternal(), func(b []byte) (bool, error) {
		a, ok, err := parseNATPMPExternal(b)
		if ok {
			ext = a
		}
		return ok, err
	})
	if err == nil && ext.IsUnspecified() {
		err = because(ErrNoAddress, errors.New("gateway has no external address"))
	}
	return ext, err
}

// natpmpMapping is one live NAT-PMP mapping, owned by its lease.
type natpmpMapping struct {
	open     opener
	server   netip.AddrPort
	client   netip.Addr
	to       target
	external netip.AddrPort
	lifetime uint32 // requested lifetime, seconds
}

// create is the probe's creator: it requests a mapping of the probe's client
// address and port.
func (p *natpmpProbe) create(ctx context.Context, to target, lease time.Duration) (live liveMapping, info protocol.PortMappingInfo, orphan remover, err error) {
	if err := faultinject.Point(pointMap); err != nil {
		return nil, info, nil, err
	}
	nm := &natpmpMapping{open: p.open, server: p.server, client: p.client, to: to, lifetime: uint32(lease / time.Second)}
	extPort, lifetime, out, err := nm.request(ctx, to.external, nm.lifetime)
	if err != nil {
		if out == unanswered {
			orphan = nm
		}
		return nil, info, orphan, fmt.Errorf("nat-pmp: %w", err)
	}
	nm.external = netip.AddrPortFrom(p.external, extPort)
	if err := validMapping(nm.client, nm.external, lifetime); err != nil {
		return nil, info, nm, fmt.Errorf("nat-pmp: %w", err)
	}
	if err := to.check(extPort); err != nil {
		return nil, info, nm, fmt.Errorf("nat-pmp: %w", err)
	}
	info = protocol.PortMappingInfo{
		Method:   protocol.PortMapNATPMP,
		External: nm.external,
		Internal: to.internal(),
		Lease:    time.Duration(lifetime) * time.Second,
	}
	return nm, info, nil, nil
}

func (nm *natpmpMapping) request(ctx context.Context, suggested uint16, lifetime uint32) (extPort uint16, granted uint32, out outcome, err error) {
	c, err := nm.open(ctx, nm.client)
	if err != nil {
		return 0, 0, notSent, err
	}
	defer c.Close()
	out, err = c.exchange(ctx, nm.server, buildNATPMPMap(nm.to.port, suggested, lifetime), func(b []byte) (bool, error) {
		e, l, ok, err := parseNATPMPMap(b, nm.to.port)
		if ok {
			extPort, granted = e, l
		}
		return ok, err
	})
	return extPort, granted, out, err
}

func (nm *natpmpMapping) renew(ctx context.Context) (netip.AddrPort, time.Duration, error) {
	extPort, lifetime, _, err := nm.request(ctx, nm.external.Port(), nm.lifetime)
	var ext netip.Addr
	if err == nil {
		// The map answer has the port only, and the address may have changed.
		ext, err = natpmpExternal(ctx, nm.open, nm.server, nm.client)
	}
	external := netip.AddrPortFrom(ext, extPort)
	if err == nil {
		err = validMapping(nm.client, external, lifetime)
	}
	if err == nil {
		err = nm.to.check(extPort)
	}
	if err != nil {
		return netip.AddrPort{}, 0, fmt.Errorf("nat-pmp renew: %w", err)
	}
	nm.external = external
	return external, time.Duration(lifetime) * time.Second, nil
}

func (*natpmpMapping) sign(*Claim) {} // the gateway goes by the address of the request

// remove deletes the mapping: a map request with lifetime 0 and suggested
// external port 0 (RFC 6886, section 3.4).
func (nm *natpmpMapping) remove(ctx context.Context) error {
	if _, _, _, err := nm.request(ctx, 0, 0); err != nil {
		return fmt.Errorf("nat-pmp delete: %w", err)
	}
	return nil
}
