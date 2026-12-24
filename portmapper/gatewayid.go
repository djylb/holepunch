package portmapper

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"

	"github.com/djylb/holepunch/protocol"
)

// GatewayID tells one router from another, as an address cannot: many have
// 192.168.1.1. Each field is a name of its own kind, empty when this host did
// not learn it, and the zero value knows nothing.
type GatewayID struct {
	// UDN is the unique name of the UPnP device, "uuid:" and what follows, in
	// lower case. Routers of the same make can share one.
	UDN string `json:"udn"`
	// MAC is the hardware address of the default gateway as 02:00:5e:00:53:01,
	// from the operating system's neighbor table: on Linux, macOS and Windows,
	// if the system lets the program read it. Another part of the same router
	// can have another one.
	MAC string `json:"mac"`
}

// Same compares two GatewayIDs by the names known of both. The result is
// unknown when there is none, or when the UDN and the MAC disagree.
func (id GatewayID) Same(other GatewayID) protocol.Tri {
	same, differ := false, false
	for _, names := range [...][2]string{{id.UDN, other.UDN}, {id.MAC, other.MAC}} {
		if names[0] != "" && names[1] != "" {
			same = same || names[0] == names[1]
			differ = differ || names[0] != names[1]
		}
	}
	switch {
	case same == differ:
		return protocol.TriUnknown
	case same:
		return protocol.TriTrue
	default:
		return protocol.TriFalse
	}
}

const maxUDN = 256

// parseUDN returns the UDN in a device description, or "" for none or one
// that says nothing.
func parseUDN(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > maxUDN || strings.Trim(strings.TrimPrefix(s, "uuid:"), "0-") == "" {
		return ""
	}
	return s
}

// macString returns a hardware address as GatewayID has it, or "" for one
// that names nothing: all zeros or ones, or what systems show instead to
// programs that may not know it.
func macString(b []byte) string {
	if len(b) != 6 && len(b) != 8 {
		return ""
	}
	switch s := net.HardwareAddr(b).String(); strings.Trim(s, "0:") {
	case "", "ff:ff:ff:ff:ff:ff", "2": // the last is 02:00:00:00:00:00
		return ""
	default:
		return s
	}
}

// identify notes what is known of the gateway that has the opening.
func (m *Mapper) identify(op *opening) {
	if mac := m.neighbor(op.way.local, op.way.gw); mac != "" {
		op.id.MAC = mac
	}
	if svc := op.service(); svc != nil && svc.udn != "" {
		op.id.UDN = svc.udn
	}
}

// systemNeighbor returns the hardware address of addr on the network of
// local, an address of this host, or "" when the system does not tell.
func systemNeighbor(local, addr netip.Addr) string {
	if !local.IsValid() || !addr.IsValid() {
		return ""
	}
	index, err := interfaceOf(local)
	if err != nil {
		return ""
	}
	return macString(neighbor(index, addr.WithZone("")))
}

// The part of a BSD routing message that a neighbor's entry uses, as macOS
// lays it out.
const (
	rtmHeaderLen = 92
	rtmIndex     = 4
	rtmAddrs     = 12
	rtaDst       = 1
	rtaGateway   = 2
	afInet       = 2
	afLink       = 18
	afInet6      = 30
)

// findRouteNeighbor looks for addr on an interface in a dump of the entries
// of macOS's routing table that have link-layer information.
func findRouteNeighbor(b []byte, index int, addr netip.Addr) []byte {
	for len(b) >= rtmHeaderLen {
		size := int(binary.NativeEndian.Uint16(b))
		if size < rtmHeaderLen || size > len(b) {
			return nil
		}
		msg := b[:size]
		b = b[size:]
		if int(binary.NativeEndian.Uint16(msg[rtmIndex:])) != index || binary.NativeEndian.Uint32(msg[rtmAddrs:])&(rtaDst|rtaGateway) != rtaDst|rtaGateway {
			continue
		}
		dst, rest := cutSockaddr(msg[rtmHeaderLen:])
		link, _ := cutSockaddr(rest)
		if routeAddr(dst) != addr || len(link) < 8 || link[1] != afLink {
			continue
		}
		name, mac := int(link[5]), int(link[6])
		if mac > 0 && len(link) >= 8+name+mac {
			return link[8+name:][:mac]
		}
	}
	return nil
}

// cutSockaddr splits a socket address, which begins with its length, from the
// ones after it, each aligned to 4 bytes.
func cutSockaddr(b []byte) (sa, rest []byte) {
	if len(b) == 0 {
		return nil, nil
	}
	n := int(b[0])
	return b[:min(n, len(b))], b[min(max((n+3)&^3, 4), len(b)):]
}

func routeAddr(sa []byte) netip.Addr {
	switch {
	case len(sa) >= 8 && sa[1] == afInet:
		return netip.AddrFrom4([4]byte(sa[4:]))
	case len(sa) >= 24 && sa[1] == afInet6:
		a := [16]byte(sa[8:])
		if a[0] == 0xfe && a[1]&0xc0 == 0x80 {
			a[2], a[3] = 0, 0 // the kernel keeps the interface there
		}
		return netip.AddrFrom16(a)
	}
	return netip.Addr{}
}
