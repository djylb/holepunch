package portmapper

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/protocol"
)

// PCP wire format (RFC 6887). Only the ANNOUNCE and MAP opcodes are used.
const (
	pcpVersion    = 2
	pcpOpAnnounce = 0
	pcpOpMap      = 1
	pcpOpReply    = 0x80
	pcpHeaderLen  = 24
	pcpMapLen     = 36
	pcpMapMsgLen  = pcpHeaderLen + pcpMapLen

	pcpOptThirdParty = 1 // the option's data is the internal address
	pcpThirdPartyLen = 16
)

type pcpResultCode uint8

const (
	pcpSuccess         pcpResultCode = 0
	pcpUnsuppVersion   pcpResultCode = 1
	pcpNotAuthorized   pcpResultCode = 2
	pcpUnsuppOpcode    pcpResultCode = 4
	pcpUnsuppOption    pcpResultCode = 5
	pcpNetworkFailure  pcpResultCode = 7
	pcpUnsuppProtocol  pcpResultCode = 9
	pcpAddressMismatch pcpResultCode = 12
)

var pcpResultNames = [...]string{
	"SUCCESS", "UNSUPP_VERSION", "NOT_AUTHORIZED", "MALFORMED_REQUEST", "UNSUPP_OPCODE",
	"UNSUPP_OPTION", "MALFORMED_OPTION", "NETWORK_FAILURE", "NO_RESOURCES", "UNSUPP_PROTOCOL",
	"USER_EX_QUOTA", "CANNOT_PROVIDE_EXTERNAL", "ADDRESS_MISMATCH", "EXCESSIVE_REMOTE_PEERS",
}

func (c pcpResultCode) String() string {
	if int(c) < len(pcpResultNames) {
		return pcpResultNames[c]
	}
	return fmt.Sprintf("result(%d)", uint8(c))
}

// pcpMapResponse is a parsed and validated MAP answer.
type pcpMapResponse struct {
	code     pcpResultCode
	lifetime uint32
	external netip.AddrPort
}

// buildPCPHeader returns a request of size bytes with the common header set.
func buildPCPHeader(op byte, client netip.Addr, lifetime uint32, size int) []byte {
	pkt := make([]byte, size)
	pkt[0], pkt[1] = pcpVersion, op
	binary.BigEndian.PutUint32(pkt[4:8], lifetime)
	clientIP := client.As16()
	copy(pkt[8:24], clientIP[:])
	return pkt
}

// buildPCPMap encodes a MAP request for the given client and transport port.
// suggested is the external address hint; an invalid suggested address means
// "no preference": ::ffff:0.0.0.0 for an IPv4 internal address and :: for an
// IPv6 one (RFC 6887, section 11.1). An internal address other than the
// client's goes into a THIRD_PARTY option (RFC 6887, section 13.1). One mapping uses the same nonce for its create, every
// renewal and its delete (RFC 6887, section 11.2).
func buildPCPMap(client, internal netip.Addr, nonce [12]byte, port mappedPort, suggested netip.AddrPort, lifetime uint32) []byte {
	pkt := buildPCPHeader(pcpOpMap, client, lifetime, pcpMapMsgLen)

	op := pkt[pcpHeaderLen:]
	copy(op[0:12], nonce[:])
	op[12] = byte(port.proto)
	binary.BigEndian.PutUint16(op[16:18], port.number)
	binary.BigEndian.PutUint16(op[18:20], suggested.Port())
	extIP := netip.IPv4Unspecified()
	if internal.Is6() {
		extIP = netip.IPv6Unspecified()
	}
	if suggested.Addr().IsValid() {
		extIP = suggested.Addr()
	}
	ext16 := extIP.As16()
	copy(op[20:36], ext16[:])
	if internal != client {
		in16 := internal.As16()
		return slices.Concat(pkt, []byte{pcpOptThirdParty, 0, 0, pcpThirdPartyLen}, in16[:])
	}
	return pkt
}

// parsePCPMap checks whether b answers the MAP request identified by nonce
// and port. It returns ok=false for datagrams that are not that
// answer and an error for a definitive negative answer.
func parsePCPMap(b []byte, nonce [12]byte, port mappedPort) (resp pcpMapResponse, ok bool, err error) {
	if len(b) >= 2 && b[0] == natpmpVersion && b[1] >= pcpOpReply {
		return resp, false, errPCPUnsupported // a NAT-PMP-only server answers with version 0
	}
	if len(b) < pcpHeaderLen || b[0] != pcpVersion || b[1] != pcpOpMap|pcpOpReply {
		return resp, false, nil
	}
	resp.code = pcpResultCode(b[3])
	resp.lifetime = binary.BigEndian.Uint32(b[4:8])
	if len(b) < pcpMapMsgLen {
		if resp.code != pcpSuccess {
			// An error answer may omit the opcode payload; there is nothing to match.
			return resp, false, pcpError(resp.code)
		}
		return resp, false, nil
	}
	op := b[pcpHeaderLen:]
	if [12]byte(op[0:12]) != nonce || binary.BigEndian.Uint16(op[16:18]) != port.number {
		return resp, false, nil // another request's answer
	}
	if resp.code != pcpSuccess {
		return resp, false, pcpError(resp.code)
	}
	if op[12] != byte(port.proto) {
		return resp, false, fmt.Errorf("pcp: answer for protocol %d, want %s", op[12], port.proto)
	}
	resp.external = netip.AddrPortFrom(netip.AddrFrom16([16]byte(op[20:36])).Unmap(), binary.BigEndian.Uint16(op[18:20]))
	return resp, true, nil
}

func pcpError(code pcpResultCode) error {
	reason := ErrRefused
	switch code {
	case pcpUnsuppVersion:
		return errPCPUnsupported
	case pcpUnsuppOpcode, pcpUnsuppOption, pcpUnsuppProtocol:
		reason = ErrNoService
	case pcpNetworkFailure:
		reason = ErrNoAddress
	default:
	}
	return because(reason, fmt.Errorf("pcp: gateway answered %s", code))
}

// parsePCPAnnounce checks whether b is the answer to an ANNOUNCE request, with
// results as parsePCPMap. Any answer in PCP's own version will do, except one
// that refuses the client.
func parsePCPAnnounce(b []byte) (ok bool, err error) {
	if len(b) >= 2 && b[0] == natpmpVersion && b[1] >= pcpOpReply {
		return false, errPCPUnsupported
	}
	if len(b) < pcpHeaderLen || b[0] != pcpVersion || b[1] != pcpOpAnnounce|pcpOpReply {
		return false, nil
	}
	switch code := pcpResultCode(b[3]); code {
	case pcpSuccess, pcpUnsuppOpcode: // servers older than the opcode's final form map ports all the same
		return true, nil
	case pcpNotAuthorized:
		return false, because(ErrDisabled, fmt.Errorf("pcp: gateway answered %s", code))
	default:
		return false, pcpError(code)
	}
}

// pcpAnnounce asks whether the gateway speaks PCP. The ANNOUNCE request has
// no effect there (RFC 6887, section 14.1).
func pcpAnnounce(ctx context.Context, open opener, server netip.AddrPort, client netip.Addr) error {
	c, err := open(ctx, client)
	if err == nil {
		defer c.Close()
		_, err = c.exchange(ctx, server, buildPCPHeader(pcpOpAnnounce, client, 0, pcpHeaderLen), parsePCPAnnounce)
	}
	if err != nil {
		return fmt.Errorf("pcp: %w", err)
	}
	return nil
}

// pcpMapping is one live PCP mapping, owned by its lease.
type pcpMapping struct {
	open     opener
	server   netip.AddrPort // gateway:5351
	client   netip.Addr     // PCP client address; requests are sent from it
	nonce    [12]byte
	lifetime uint32 // requested lifetime, seconds
	to       target
	external netip.AddrPort // last assigned external address
}

// pcpCreate requests a new mapping of to for client. When the gateway may hold
// a mapping although the request failed — the request was sent but not
// answered, or the answer is unusable — it is returned as orphan, for the
// caller to delete.
func pcpCreate(ctx context.Context, open opener, server netip.AddrPort, client netip.Addr, to target, lease time.Duration) (live liveMapping, info protocol.PortMappingInfo, orphan remover, err error) {
	if err := faultinject.Point(pointMap); err != nil {
		return nil, info, nil, err
	}
	p := &pcpMapping{open: open, server: server, client: client, to: to, lifetime: uint32(lease / time.Second)}
	if p.nonce = to.claim.Nonce; to.claim.Method != protocol.PortMapPCP {
		_, _ = rand.Read(p.nonce[:]) // never fails since Go 1.24
	}
	resp, out, err := p.request(ctx, netip.AddrPortFrom(netip.Addr{}, to.external), p.lifetime)
	if err != nil {
		if out == unanswered {
			orphan = p
		}
		return nil, info, orphan, fmt.Errorf("pcp: %w", err)
	}
	p.external = resp.external
	if err := validMapping(p.to.addr, resp.external, resp.lifetime); err != nil {
		return nil, info, p, fmt.Errorf("pcp: %w", err)
	}
	if err := to.check(resp.external.Port()); err != nil {
		return nil, info, p, fmt.Errorf("pcp: %w", err)
	}
	info = protocol.PortMappingInfo{
		Method:   protocol.PortMapPCP,
		External: resp.external,
		Internal: to.internal(),
		Lease:    time.Duration(resp.lifetime) * time.Second,
	}
	return p, info, nil, nil
}

func (p *pcpMapping) request(ctx context.Context, suggested netip.AddrPort, lifetime uint32) (pcpMapResponse, outcome, error) {
	c, err := p.open(ctx, p.client)
	if err != nil {
		return pcpMapResponse{}, notSent, err
	}
	defer c.Close()
	var resp pcpMapResponse
	out, err := c.exchange(ctx, p.server, buildPCPMap(p.client, p.to.addr, p.nonce, p.to.port, suggested, lifetime), func(b []byte) (bool, error) {
		r, ok, err := parsePCPMap(b, p.nonce, p.to.port)
		if ok {
			resp = r
		}
		return ok, err
	})
	return resp, out, err
}

func (p *pcpMapping) renew(ctx context.Context) (netip.AddrPort, time.Duration, error) {
	resp, _, err := p.request(ctx, p.external, p.lifetime)
	if err == nil {
		err = validMapping(p.to.addr, resp.external, resp.lifetime)
	}
	if err == nil {
		err = p.to.check(resp.external.Port())
	}
	if err != nil {
		return netip.AddrPort{}, 0, fmt.Errorf("pcp renew: %w", err)
	}
	p.external = resp.external
	return p.external, time.Duration(resp.lifetime) * time.Second, nil
}

func (p *pcpMapping) sign(c *Claim) { c.Nonce = p.nonce }

// remove deletes the mapping: a MAP request with lifetime 0 and the
// mapping's nonce (RFC 6887, section 15).
func (p *pcpMapping) remove(ctx context.Context) error {
	if _, _, err := p.request(ctx, p.external, 0); err != nil {
		return fmt.Errorf("pcp delete: %w", err)
	}
	return nil
}

// validMapping rejects answers that cannot be a peer's target or are not of
// the internal address's family.
func validMapping(internal netip.Addr, external netip.AddrPort, lifetime uint32) error {
	if external.Addr().BitLen() != internal.BitLen() || external.Addr().IsUnspecified() || external.Port() == 0 {
		return fmt.Errorf("gateway assigned an unusable external address %s", external)
	}
	if lifetime == 0 {
		return errors.New("gateway granted a zero lifetime")
	}
	return nil
}
