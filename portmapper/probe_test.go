package portmapper

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
)

func TestProbe(t *testing.T) {
	gwExt, igdExt := gwFirst, netip.MustParseAddr("198.51.100.9")
	none := netip.Addr{}
	type want struct {
		external netip.Addr
		err      error
	}
	for _, tc := range []struct {
		name  string
		gw    func(*fakeGW)
		igd   func(*fakeIGD)
		noGW  bool
		short bool // something does not answer: do not wait long for it
		want  [3]want
	}{
		{"all answer", nil, nil, false, false, [3]want{{none, nil}, {gwExt, nil}, {igdExt, nil}}},
		{"old PCP server", func(f *fakeGW) { f.announce = pcpUnsuppOpcode }, nil, false, false, [3]want{{none, nil}, {gwExt, nil}, {igdExt, nil}}},
		{"unknown protocols", func(f *fakeGW) { f.pcpMode, f.natMode = serveUnsupported, serveUnsupported }, func(f *fakeIGD) { f.services = nil }, false, false,
			[3]want{{none, ErrNoService}, {none, ErrNoService}, {none, ErrNoService}}},
		{"silence", func(f *fakeGW) { f.pcpMode, f.natMode = serveSilent, serveSilent }, func(f *fakeIGD) { f.ssdpSilent = true }, false, true,
			[3]want{{none, ErrNoAnswer}, {none, ErrNoAnswer}, {none, ErrNoAnswer}}},
		{"no uplink", func(f *fakeGW) { f.ext, f.announce = netip.IPv4Unspecified(), pcpNetworkFailure }, func(f *fakeIGD) { f.external = "0.0.0.0" }, false, false,
			[3]want{{none, ErrNoAddress}, {none, ErrNoAddress}, {none, ErrNoAddress}}},
		{"switched off", func(f *fakeGW) { f.natResult, f.announce = 2, pcpNotAuthorized }, nil, false, false,
			[3]want{{none, ErrDisabled}, {none, ErrDisabled}, {igdExt, nil}}},
		{"no gateway", nil, func(f *fakeIGD) { f.ssdpSilent = true }, true, true,
			[3]want{{none, ErrNoGateway}, {none, ErrNoGateway}, {none, ErrNoAnswer}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, igd := newFakeGW(t), newFakeIGD(t, svcIGD2)
			if tc.gw != nil {
				gw.set(tc.gw)
			}
			if tc.igd != nil {
				igd.set(tc.igd)
			}
			cfg := Config{AttemptTimeout: testkit.WaitBound(t)}
			if tc.short {
				cfg.AttemptTimeout = 300 * time.Millisecond
			}
			m := newTestMapper(t, cfg, testEnv{gw: gw, igd: igd})
			addr := loopback
			if tc.noGW {
				m.discover = func(context.Context, netip.Addr) (netip.Addr, error) { return netip.Addr{}, errNoDefaultRoute }
				addr = none
			}
			got, err := m.Probe(t.Context(), netip.IPv4Unspecified())
			if err != nil {
				t.Fatal(err)
			}
			if got.Local != loopback || got.Addr != addr || len(got.Methods) != len(preference) {
				t.Fatalf("Probe() = %+v", got)
			}
			for i, s := range got.Methods {
				if w := tc.want[i]; s.Method != preference[i] || s.External != w.external || !errors.Is(s.Err, w.err) {
					t.Errorf("%s: external %v, error %v; want %v, %v", s.Method, s.External, s.Err, w.external, w.err)
				}
			}
			adds, _, _, _ := igd.counts()
			if c := gw.counts(); adds != 0 || c.pcpCreates != 0 || c.natCreates != 0 {
				t.Errorf("Probe opened something: UPnP %d, %+v", adds, c)
			}
		})
	}
}

func TestProbeIPv6(t *testing.T) {
	needIPv6(t)
	gw, igd := newFakeGWAt(t, loopback6), newFakeIGDAt(t, loopback6, urnFirewall6)
	igd.set(func(f *fakeIGD) { f.firewall = "0" })
	m := newTestMapper(t, Config{AttemptTimeout: 2 * time.Second}, testEnv{gw: gw, igd: igd}).at(loopback6)
	m.net.set(func(n *loopNetwork) { n.perFamily = true })
	got, err := m.Probe(t.Context(), loopback6)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []error{nil, ErrAddressFamily, ErrDisabled} {
		if s := got.Methods[i]; !errors.Is(s.Err, want) || s.External.IsValid() {
			t.Errorf("%s: %v, %v; want %v", s.Method, s.External, s.Err, want)
		}
	}
	if c := gw.counts(); c.received != 1 {
		t.Errorf("the gateway got %d datagrams, want PCP's only", c.received)
	}
}

func TestProbeFails(t *testing.T) {
	m := newTestMapper(t, Config{}, testEnv{})
	if _, err := m.Probe(t.Context(), netip.Addr{}); err == nil {
		t.Error("an invalid address was accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := m.Probe(ctx, loopback); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Probe(t.Context(), loopback); !errors.Is(err, errMapperClosed) {
		t.Errorf("after Close: %v", err)
	}
}

// TestReasons: the errors of Open use the same words as those of Probe.
func TestReasons(t *testing.T) {
	gw, igd := newFakeGW(t), newFakeIGD(t, svcIGD1)
	gw.set(func(f *fakeGW) { f.pcpMode, f.natResult = serveUnsupported, 3 })
	igd.set(func(f *fakeIGD) { f.failAdds = true })
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, igd: igd})
	_, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80)})
	for _, want := range []error{ErrUnsupported, ErrNoService, ErrNoAddress, ErrRefused} {
		if !errors.Is(err, want) {
			t.Errorf("Open() = %v, want one that matches %v", err, want)
		}
	}
	if errors.Is(err, ErrNoAnswer) {
		t.Errorf("Open() = %v matches ErrNoAnswer", err)
	}
	if err := natpmpError(natpmpOpMapUDP, 2); !errors.Is(err, ErrRefused) || errors.Is(err, ErrDisabled) {
		t.Errorf("refused mapping: %v", err)
	}
}
