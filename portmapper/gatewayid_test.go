package portmapper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/djylb/holepunch/protocol"
)

const macA, macB = "02:00:5e:00:53:01", "02:00:5e:00:53:02"

func TestGatewayIDSame(t *testing.T) {
	for _, tc := range []struct {
		a, b GatewayID
		want protocol.Tri
	}{
		{GatewayID{}, GatewayID{}, protocol.TriUnknown},
		{GatewayID{UDN: "uuid:a"}, GatewayID{MAC: macA}, protocol.TriUnknown},
		{GatewayID{UDN: "uuid:a", MAC: macA}, GatewayID{MAC: macA}, protocol.TriTrue},
		{GatewayID{UDN: "uuid:a", MAC: macA}, GatewayID{UDN: "uuid:a", MAC: macA}, protocol.TriTrue},
		{GatewayID{UDN: "uuid:a"}, GatewayID{UDN: "uuid:b", MAC: macA}, protocol.TriFalse},
		{GatewayID{UDN: "uuid:a", MAC: macA}, GatewayID{UDN: "uuid:b", MAC: macB}, protocol.TriFalse},
		{GatewayID{UDN: "uuid:a", MAC: macA}, GatewayID{UDN: "uuid:a", MAC: macB}, protocol.TriUnknown},
	} {
		if got := tc.a.Same(tc.b); got != tc.want || tc.b.Same(tc.a) != got {
			t.Errorf("%+v, %+v: %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestGatewayNames(t *testing.T) {
	for s, want := range map[string]string{
		"uuid:4D696E69-444C-164E-9D41-020000000001": "uuid:4d696e69-444c-164e-9d41-020000000001",
		"uuid:00000000-0000-0000-0000-000000000000": "",
		"uuid:":                       "",
		"":                            "",
		strings.Repeat("x", maxUDN+1): "",
	} {
		if got := parseUDN(s); got != want {
			t.Errorf("parseUDN(%q) = %q", s, got)
		}
	}
	for s, want := range map[string]string{
		"\x02\x00\x5e\x00\x53\x01":         macA,
		"\x02\x00\x00\x00\x00\x00":         "",
		"\x00\x00\x00\x00\x00\x00":         "",
		"\xff\xff\xff\xff\xff\xff":         "",
		"\x01\x02":                         "",
		"\x01\x02\x03\x04\x05\x06\x07\x08": "01:02:03:04:05:06:07:08",
	} {
		if got := macString([]byte(s)); got != want {
			t.Errorf("macString(%x) = %q", s, got)
		}
	}
}

// TestProbeID: Probe returns the names it could learn, the UDN of a device
// without an uplink too, and a Claim keeps them.
func TestProbeID(t *testing.T) {
	_, igd, m := claimEnv(t)
	if c := crash(t, m, web(false, protocol.PortMapPCP)); c.GatewayID != (GatewayID{}) {
		t.Errorf("a PCP Claim has %+v", c.GatewayID)
	}
	m.neighbor = func(local, addr netip.Addr) string {
		if local != loopback || addr != loopback {
			t.Errorf("neighbor(%v, %v)", local, addr)
		}
		return macA
	}
	want := GatewayID{UDN: "uuid:fake", MAC: macA}
	igd.set(func(f *fakeIGD) { f.external = "0.0.0.0" })
	if g, err := m.Probe(t.Context(), loopback); err != nil {
		t.Errorf("without an uplink: %v", err)
	} else if g.ID != want {
		t.Errorf("without an uplink: %+v", g.ID)
	}
	igd.set(func(f *fakeIGD) { f.external = "198.51.100.9" })
	if c := crash(t, m, web(false, protocol.PortMapUPnP)); c.GatewayID != want {
		t.Errorf("a UPnP Claim has %+v", c.GatewayID)
	}
	igd.set(func(f *fakeIGD) { f.ssdpSilent = true })
	m.cfg.AttemptTimeout /= 20
	if g, err := m.Probe(t.Context(), loopback); err != nil {
		t.Errorf("without UPnP: %v", err)
	} else if g.ID != (GatewayID{MAC: macA}) {
		t.Errorf("without UPnP: %+v", g.ID)
	}
}

// TestClaimOfAnotherGateway: the router at the same address is another one.
// It is asked for a new opening, and not to remove what it cannot have.
func TestClaimOfAnotherGateway(t *testing.T) {
	for _, method := range preference {
		t.Run(string(method), func(t *testing.T) {
			gw, igd, m := claimEnv(t)
			c := crash(t, m, web(false, method))
			c.GatewayID = GatewayID{MAC: macA}
			if method == protocol.PortMapUPnP {
				c.GatewayID.UDN = "uuid:other"
			}
			m.neighbor = func(netip.Addr, netip.Addr) string { return macB }
			if err := m.Remove(t.Context(), c); !errors.Is(err, errOtherGateway) {
				t.Fatalf("Remove() = %v", err)
			}
			if _, _, deletes, active := igd.counts(); deletes != 0 || gw.active()+active != 1 {
				t.Fatalf("%d deletes, %d and %d left", deletes, gw.active(), active)
			}
			m.neighbor = func(netip.Addr, netip.Addr) string { return macA } // the claimed one after all
			if method == protocol.PortMapUPnP {
				c.GatewayID.UDN = "uuid:fake"
			}
			if err := m.Remove(t.Context(), c); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("nonce", func(t *testing.T) {
		_, _, m := claimEnv(t)
		req := web(false, protocol.PortMapPCP)
		req.Claim = crash(t, m, req)
		if err := m.Remove(t.Context(), req.Claim); err != nil {
			t.Fatal(err)
		}
		req.Claim.GatewayID.MAC = macA
		m.neighbor = func(netip.Addr, netip.Addr) string { return macB }
		l, err := m.Open(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		if c := l.Claim(); c.Nonce == req.Claim.Nonce || c.GatewayID.MAC != macB {
			t.Errorf("Claim at the other gateway = %+v", c)
		}
	})
}

// routeEntry is a message of macOS's routing table dump.
func routeEntry(index int, dst netip.Addr, iface string, mac []byte) []byte {
	b := append([]byte(nil), make([]byte, rtmHeaderLen)...)
	binary.NativeEndian.PutUint16(b[rtmIndex:], uint16(index))
	binary.NativeEndian.PutUint32(b[rtmAddrs:], rtaDst|rtaGateway|4)
	if dst.Is4() {
		b = append(append(b, 16, afInet, 0, 0), dst.AsSlice()...)
		b = append(b, make([]byte, 8)...)
	} else {
		ip := dst.As16()
		ip[3] = byte(index) // where the kernel has the scope
		b = append(append(b, 28, afInet6, 0, 0, 0, 0, 0, 0), ip[:]...)
		b = append(b, 0, 0, 0, 0)
	}
	link := append([]byte{0, afLink, byte(index), 0, 6, byte(len(iface)), byte(len(mac)), 0}, iface...)
	link = append(link, mac...)
	link[0] = byte(len(link))
	b = append(b, link...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = append(b, 0, 0, 0, 0) // an empty netmask
	binary.NativeEndian.PutUint16(b, uint16(len(b)))
	return b
}

func TestFindRouteNeighbor(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fe80::1")
	mac := []byte{2, 0, 0x5e, 0, 0x53, 1}
	other := []byte{2, 0, 0x5e, 0, 0x53, 2}
	dump := bytes.Join([][]byte{
		routeEntry(4, v4, "en0", other), routeEntry(5, v4.Next(), "en10", other), routeEntry(5, netip.MustParseAddr("192.0.2.9"), "en10", nil),
		routeEntry(5, v4, "en10", mac), routeEntry(5, v6, "en10", mac),
	}, nil)
	for _, addr := range []netip.Addr{v4, v6} {
		if got := findRouteNeighbor(dump, 5, addr); !bytes.Equal(got, mac) {
			t.Errorf("%v: %x", addr, got)
		}
		if got := findRouteNeighbor(dump, 6, addr); got != nil {
			t.Errorf("%v on another interface: %x", addr, got)
		}
	}
	if got := findRouteNeighbor(dump, 5, netip.MustParseAddr("192.0.2.9")); got != nil {
		t.Errorf("unresolved: %x", got)
	}
}

func FuzzFindRouteNeighbor(f *testing.F) {
	addr := netip.MustParseAddr("192.0.2.1")
	f.Add(routeEntry(5, addr, "en0", []byte{2, 0, 0x5e, 0, 0x53, 1}))
	f.Fuzz(func(_ *testing.T, b []byte) { _ = findRouteNeighbor(b, 5, addr) })
}
