package portmapper

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

var (
	loopback6 = netip.IPv6Loopback()
	device4   = netip.MustParseAddr("192.168.7.20")
	device6   = netip.MustParseAddr("2001:db8:7::20")
)

func needIPv6(t *testing.T) {
	t.Helper()
	c, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback6, 0)))
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	_ = c.Close()
}

// at makes the test Mapper use addr as its own address and as its gateway.
func (m *testMapper) at(addr netip.Addr) *testMapper {
	m.net.set(func(n *loopNetwork) { n.outbound = addr })
	m.discover = func(context.Context, netip.Addr) (netip.Addr, error) { return addr, nil }
	return m
}

func TestPCPThirdPartyRequest(t *testing.T) {
	port := mappedPort{tcp, 443}
	if pkt := buildPCPMap(device6, device6, testNonce, port, netip.AddrPort{}, 60); len(pkt) != pcpMapMsgLen || netip.AddrFrom16([16]byte(pkt[44:60])) != netip.IPv6Unspecified() {
		t.Fatalf("own IPv6 request = %x", pkt)
	}
	pkt := buildPCPMap(loopback, device4, testNonce, port, netip.AddrPort{}, 60)
	opt := pkt[pcpMapMsgLen:]
	if netip.AddrFrom16([16]byte(pkt[8:24])).Unmap() != loopback || len(opt) != 20 ||
		binary.BigEndian.Uint32(opt) != 0x01000010 || netip.AddrFrom16([16]byte(opt[4:])).Unmap() != device4 {
		t.Fatalf("third-party request = %x", pkt)
	}
}

func TestOpenPCP(t *testing.T) {
	for _, tc := range []struct {
		name     string
		gateway  netip.Addr
		internal netip.Addr
		device   bool
	}{
		{"device IPv4", loopback, device4, true},
		{"own IPv6", loopback6, loopback6, false},
		{"device IPv6", loopback6, device6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.gateway.Is6() {
				needIPv6(t)
			}
			gw := newFakeGWAt(t, tc.gateway)
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw}).at(tc.gateway)
			req := Request{Network: "tcp", Internal: netip.AddrPortFrom(tc.internal, 443), ExternalPort: 8443, OtherDevice: tc.device, Policy: policy(0, protocol.PortMapPCP, protocol.PortMapNATPMP)}
			l, err := m.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			want := protocol.PortMappingInfo{Method: protocol.PortMapPCP, External: netip.AddrPortFrom(gw.ext, 8443), Internal: req.Internal, Lease: time.Hour}
			if tc.internal.Is6() {
				want.External = netip.AddrPortFrom(tc.internal, 8443)
			}
			if info, _ := l.Info(); info != want {
				t.Fatalf("Info() = %+v, want %+v", info, want)
			}
			gw.set(func(f *fakeGW) {
				if f.internal != tc.internal || f.natExtQueries != 0 {
					t.Errorf("gateway opened %v, NAT-PMP queries %d", f.internal, f.natExtQueries)
				}
			})
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			if gw.active() != 0 {
				t.Fatal("the opening is still there after Close")
			}
		})
	}
}

func TestOpenUPnPForDevice(t *testing.T) {
	igd := newFakeIGD(t, svcIGD1)
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{igd: igd})
	l, err := m.Open(t.Context(), Request{Network: "udp", Internal: netip.AddrPortFrom(device4, 53), OtherDevice: true})
	if err != nil {
		t.Fatal(err)
	}
	igd.set(func(f *fakeIGD) {
		if got := f.active[mappedPort{udp, 53}].internal; got != "192.168.7.20:53" {
			t.Errorf("mapped to %q", got)
		}
	})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenUPnPPinhole(t *testing.T) {
	needIPv6(t)
	for _, tc := range []struct {
		name string
		at   netip.Addr // where the IGD answers
	}{{"over IPv6", loopback6}, {"over IPv4", loopback}} {
		t.Run(tc.name, func(t *testing.T) {
			fc := timeshim.NewFake(time.Unix(0, 0))
			igd := newFakeIGDAt(t, tc.at, svcIGD2, urnFirewall6)
			m := newTestMapper(t, Config{AttemptTimeout: 2 * time.Second}, testEnv{igd: igd, clk: fc}).at(loopback6)
			// Each family has its own address and gateway.
			m.net.set(func(n *loopNetwork) { n.perFamily = true })
			m.discover = func(_ context.Context, local netip.Addr) (netip.Addr, error) { return local, nil }
			l, err := m.Open(t.Context(), Request{
				Network: "tcp", Internal: netip.AddrPortFrom(device6, 22), OtherDevice: true, Policy: policy(600, protocol.PortMapUPnP),
			})
			if err != nil {
				t.Fatal(err)
			}
			if info, _ := l.Info(); info.External != info.Internal || info.Lease != 10*time.Minute {
				t.Fatalf("Info() = %+v", info)
			}
			// The gateway forgets the opening and gives its ID to another
			// one: the renewal makes it again and leaves the other alone.
			igd.set(func(f *fakeIGD) {
				if f.pinholes["1"] != "2001:db8:7::20/22/6" {
					t.Errorf("pinholes = %v", f.pinholes)
				}
				f.pinholes["1"] = "another"
			})
			waitPending(t, fc)
			fc.Advance(5 * time.Minute)
			waitPending(t, fc)
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			igd.set(func(f *fakeIGD) {
				if f.adds != 2 || f.deletes != 1 || len(f.pinholes) != 1 || f.pinholes["1"] != "another" {
					t.Errorf("adds %d, deletes %d, left %v", f.adds, f.deletes, f.pinholes)
				}
			})
		})
	}
}

func TestOpenPinholeFirewallOff(t *testing.T) {
	igd := newFakeIGD(t, urnFirewall6)
	igd.set(func(f *fakeIGD) { f.firewall = "0" })
	svc, err := fetchFirewall(t, igd)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.pinholesAllowed(t.Context()); err == nil {
		t.Fatal("an opening in a firewall that is off was accepted")
	}
}

func fetchFirewall(t *testing.T, igd *fakeIGD) (*soapService, error) {
	t.Helper()
	m := newTestMapper(t, Config{}, testEnv{igd: igd})
	way := route{loopback, loopback}
	loc, _, err := ssdpSearch(t.Context(), m.openRequest, way, m.ssdpPort, false)
	if err != nil {
		return nil, err
	}
	hc := m.upnpClient(loopback)
	desc, err := fetchDescription(t.Context(), hc, loc)
	if err != nil {
		return nil, err
	}
	services, err := wanServices(desc, loc, hc, urnFirewall6)
	if err != nil {
		return nil, err
	}
	return services[0], nil
}

// TestLeaseReportsChange: a renewal that brings another external address and
// a lease that ran out without one are both reported, once each.
func TestLeaseReportsChange(t *testing.T) {
	for _, method := range []protocol.PortMapMethod{protocol.PortMapPCP, protocol.PortMapNATPMP} {
		t.Run(string(method), func(t *testing.T) {
			gw := newFakeGW(t)
			gw.set(func(f *fakeGW) { f.grant = 600 })
			fc := timeshim.NewFake(time.Unix(0, 0))
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, clk: fc})
			l, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80), Policy: policy(600, method)})
			if err != nil {
				t.Fatal(err)
			}
			first, changed := l.Info()
			moved := netip.MustParseAddr("203.0.113.99")
			gw.set(func(f *fakeGW) { f.ext = moved })
			waitPending(t, fc)
			fc.Advance(5 * time.Minute)
			waitChanged(t, changed)
			info, changed := l.Info()
			if first.External.Addr() != gwFirst || info.External != netip.AddrPortFrom(moved, 80) {
				t.Fatalf("external %v then %v", first.External, info.External)
			}

			gw.set(func(f *fakeGW) { f.pcpMode, f.natMode = serveUnsupported, serveUnsupported }) // fails at once
			for step := range 3 {                                                                 // half the lifetime, three quarters, all of it
				select {
				case <-changed:
					t.Fatalf("reported before the lease ran out, step %d", step)
				default:
				}
				waitPending(t, fc)
				fc.AdvanceToNext()
			}
			waitChanged(t, changed)
			info, changed = l.Info()
			if info.External.IsValid() || info.Internal != first.Internal {
				t.Fatalf("after expiry: %+v", info)
			}

			gw.set(func(f *fakeGW) { f.pcpMode, f.natMode = serveOK, serveOK })
			waitPending(t, fc)
			fc.AdvanceToNext()
			waitChanged(t, changed)
			if info, _ = l.Info(); info.External != netip.AddrPortFrom(moved, 80) {
				t.Fatalf("after recovery: %+v", info)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

var gwFirst = netip.MustParseAddr("203.0.113.7") // newFakeGW's external address

func waitChanged(t *testing.T, changed <-chan struct{}) {
	t.Helper()
	select {
	case <-changed:
	case <-time.After(testkit.WaitBound(t)):
		t.Fatal("the change was not reported")
	}
}

func TestOpenInvalid(t *testing.T) {
	m := newTestMapper(t, Config{}, testEnv{})
	for _, req := range []Request{
		{Internal: netip.AddrPortFrom(loopback, 1)},
		{Network: "tcp6", Internal: netip.AddrPortFrom(loopback, 1)},
		{Network: "tcp", Internal: netip.AddrPortFrom(netip.IPv4Unspecified(), 1), OtherDevice: true},
	} {
		if _, err := m.Open(t.Context(), req); err == nil {
			t.Errorf("Open(%+v) succeeded", req)
		}
	}
	req := Request{Network: "tcp", Internal: netip.AddrPortFrom(device6, 1), OtherDevice: true, Policy: policy(0, protocol.PortMapNATPMP)}
	if _, err := m.Open(t.Context(), req); !errors.Is(err, ErrUnsupported) {
		t.Errorf("IPv6 with NAT-PMP only: %v", err)
	}
}

// TestPermanentMappingRenewed: a mapping without a lease is looked after as
// well: a gateway that forgot it gets it again, and its new address and its
// silence are reported.
func TestPermanentMappingRenewed(t *testing.T) {
	igd := newFakeIGD(t, svcIGD1)
	igd.set(func(f *fakeIGD) { f.permanentOnly = true })
	fc := timeshim.NewFake(time.Unix(0, 0))
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{igd: igd, clk: fc})
	l, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80)})
	if err != nil {
		t.Fatal(err)
	}
	_, changed := l.Info()
	igd.set(func(f *fakeIGD) { clear(f.active); f.external = "198.51.100.10" })
	waitPending(t, fc)
	fc.Advance(permanentCheck / 2)
	waitChanged(t, changed)
	info, changed := l.Info()
	if info.External.String() != "198.51.100.10:80" || info.Lease != 0 {
		t.Fatalf("after the restart: %+v", info)
	}
	if adds, _, _, active := igd.counts(); adds != 2 || active != 1 {
		t.Fatalf("adds %d, active %d", adds, active)
	}
	igd.set(func(f *fakeIGD) { f.failAdds = true })
	for range 3 {
		waitPending(t, fc)
		fc.AdvanceToNext()
	}
	waitChanged(t, changed)
	if info, _ = l.Info(); info.External.IsValid() || info.Lease != 0 {
		t.Fatalf("after the loss: %+v", info)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestServicesOnLinkLocalHost(t *testing.T) {
	loc, err := url.Parse("http://[fe80::1%25eth0]:5000/root.xml")
	if err != nil {
		t.Fatal(err)
	}
	for base, want := range map[string]string{
		"":                        "fe80::1%eth0 5000",
		"http://[fe80::1]:6000/":  "fe80::1%eth0 6000",
		"http://[fe80::1]/":       "fe80::1%eth0 80",
		"http://[fe80::2]:6000/":  "",
		"http://192.0.2.1:6000/":  "",
		"http://gateway.test:80/": "",
	} {
		desc := &upnpDescription{URLBase: base, Device: upnpDevice{Services: []upnpServiceDesc{{ServiceType: urnFirewall6, ControlURL: "/ctl"}}}}
		services, err := wanServices(desc, loc, nil, urnFirewall6)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if len(services) > 0 {
			got = services[0].control.Hostname() + " " + services[0].control.Port()
		}
		if got != want {
			t.Errorf("base %q: control at %q, want %q", base, got, want)
		}
	}
}
