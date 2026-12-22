package portmapper

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// openTCP opens local for TCP and returns the lease in the form Map does.
func openTCP(ctx context.Context, m *testMapper, local netip.AddrPort, p protocol.PortMappingPolicy) (protocol.PortMappingInfo, func() error, error) {
	l, err := m.Open(ctx, Request{Network: "tcp", Internal: local, Policy: p})
	if err != nil {
		return protocol.PortMappingInfo{}, nil, err
	}
	info, _ := l.Info()
	return info, l.Close, nil
}

// portState reports the two independent gateway entries for a port number
// and the last port renewed. The fakes preserve the suggested port here.
func (env testEnv) portState(number uint16) (hasTCP, hasUDP bool, renewed mappedPort) {
	t, u := mappedPort{tcp, number}, mappedPort{udp, number}
	if f := env.igd; f != nil {
		f.mu.Lock()
		defer f.mu.Unlock()
		_, hasTCP = f.active[t]
		_, hasUDP = f.active[u]
		return hasTCP, hasUDP, f.lastRenew
	}
	f := env.gw
	f.mu.Lock()
	defer f.mu.Unlock()
	_, pt := f.pcpActive[t]
	_, pu := f.pcpActive[u]
	_, nt := f.natActive[t]
	_, nu := f.natActive[u]
	return pt || nt, pu || nu, f.lastRenew
}

func TestOpenTCPSamePortAsUDP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		method  protocol.PortMapMethod
		service string
	}{
		{"PCP", protocol.PortMapPCP, ""},
		{"NAT-PMP", protocol.PortMapNATPMP, ""},
		{"IGD2", protocol.PortMapUPnP, svcIGD2},
		{"IGD1", protocol.PortMapUPnP, svcIGD1},
		{"PPP", protocol.PortMapUPnP, svcPPP1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := timeshim.NewFake(time.Unix(0, 0))
			env := testEnv{clk: fc}
			if tc.service != "" {
				env.igd = newFakeIGD(t, tc.service)
			} else {
				env.gw = newFakeGW(t)
			}
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, env)
			pc := listenLoopback(t)
			local := netip.AddrPortFrom(loopback, portOf(pc))
			ctx, cancel := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			var udpInfo protocol.PortMappingInfo
			var releaseUDP func() error
			var udpErr error
			wg.Go(func() {
				udpInfo, releaseUDP, udpErr = m.Map(ctx, pc, policy(0, tc.method))
			})
			info, release, err := openTCP(ctx, m, local, policy(120, tc.method))
			wg.Wait()
			cancel() // ending the setup context must leave both leases alive
			if err != nil || udpErr != nil {
				t.Fatalf("Open = %v, Map = %v", err, udpErr)
			}
			want := udpInfo
			want.Lease = 2 * time.Minute
			if info != want || info.Internal != local || info.Method != tc.method || info.Report().LeaseSeconds != 120 {
				t.Fatalf("Open = %+v, UDP = %+v", info, udpInfo)
			}
			if hasTCP, hasUDP, _ := env.portState(local.Port()); !hasTCP || !hasUDP {
				t.Fatalf("after create: TCP=%v UDP=%v", hasTCP, hasUDP)
			}

			// Only TCP is due for renewal. Wait for the next timer too, so
			// the gateway reply must have been accepted as a success.
			wait, stop := context.WithTimeout(t.Context(), testkit.WaitBound(t))
			defer stop()
			if err := fc.WaitPending(wait, 2); err != nil {
				t.Fatal(err)
			}
			fc.Advance(time.Minute)
			if err := fc.WaitDeadline(wait, fc.Now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, _, renewed := env.portState(local.Port()); renewed != (mappedPort{tcp, local.Port()}) {
				t.Fatalf("renewed %+v, want TCP port %d", renewed, local.Port())
			}
			for range 2 {
				if err := release(); err != nil {
					t.Fatal(err)
				}
			}
			if hasTCP, hasUDP, _ := env.portState(local.Port()); hasTCP || !hasUDP {
				t.Fatalf("after TCP release: TCP=%v UDP=%v", hasTCP, hasUDP)
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			if err := releaseUDP(); err != nil {
				t.Fatal(err)
			}
			if hasTCP, hasUDP, _ := env.portState(local.Port()); hasTCP || hasUDP || fc.Pending() != 0 {
				t.Fatalf("after Close: TCP=%v UDP=%v timers=%d", hasTCP, hasUDP, fc.Pending())
			}
			if _, _, err := openTCP(t.Context(), m, local, policy(0)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Open after Close = %v", err)
			}
		})
	}
}

func TestOpenTCPCancelAfterCreate(t *testing.T) {
	for _, method := range []protocol.PortMapMethod{protocol.PortMapPCP, protocol.PortMapNATPMP} {
		t.Run(string(method), func(t *testing.T) {
			gw := newFakeGW(t)
			env := testEnv{gw: gw}
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, env)
			pc := listenLoopback(t)
			p := policy(0, method)
			info, release, err := m.Map(t.Context(), pc, p)
			if err != nil {
				t.Fatal(err)
			}
			gw.set(func(f *fakeGW) { f.pcpMode, f.natMode = serveNoReply, serveNoReply })
			ctx, cancel := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			var got protocol.PortMappingInfo
			var undo func() error
			wg.Go(func() { got, undo, err = openTCP(ctx, m, info.Internal, p) })
			defer wg.Wait()
			defer cancel()
			testkit.WaitFor(t, "TCP create with lost reply", func() bool { return gw.active() == 2 })
			cancel()
			wg.Wait()
			if !errors.Is(err, context.Canceled) || got != (protocol.PortMappingInfo{}) || undo != nil {
				t.Fatalf("Open = %+v, %v, want cancellation without a lease", got, err)
			}
			testkit.WaitFor(t, "TCP compensating delete", func() bool { return gw.active() == 1 })
			if hasTCP, hasUDP, _ := env.portState(info.Internal.Port()); hasTCP || !hasUDP {
				t.Fatalf("after cancellation: TCP=%v UDP=%v", hasTCP, hasUDP)
			}
			if err := release(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOpenTCPWildcardAndFallback(t *testing.T) {
	gw := newFakeGW(t)
	gw.set(func(f *fakeGW) { f.grant = 0 }) // unusable PCP and NAT-PMP grants
	igd := newFakeIGD(t, svcIGD2, svcPPP1)
	igd.set(func(f *fakeIGD) {
		f.failAddsOn = svcIGD2
		f.permanentOnly = true
		f.active[mappedPort{tcp, 1234}] = upnpEntry{internal: "occupied"}
	})
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, igd: igd})
	info, release, err := openTCP(t.Context(), m, netip.AddrPortFrom(netip.IPv4Unspecified(), 1234), policy(0))
	if err != nil {
		t.Fatal(err)
	}
	if info.Method != protocol.PortMapUPnP || info.Internal != netip.AddrPortFrom(loopback, 1234) ||
		info.External.Port() == 1234 || info.Lease != 0 || info.Report().LeaseSeconds != 0 {
		t.Fatalf("Open = %+v", info)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if c := gw.counts(); c.pcpDeletes != 1 || c.natDeletes != 1 || gw.active() != 0 {
		t.Fatalf("unusable grants after Close: %+v", c)
	}
	if adds, renews, deletes, active := igd.counts(); adds != 1 || renews != 0 || deletes != 1 || active != 1 {
		t.Fatalf("adds=%d renews=%d deletes=%d active=%d", adds, renews, deletes, active)
	}
}

func TestOpenTCPInvalidInput(t *testing.T) {
	gw := newFakeGW(t)
	m := newTestMapper(t, Config{}, testEnv{gw: gw})
	for _, local := range []netip.AddrPort{
		{}, netip.AddrPortFrom(netip.Addr{}, 1), netip.AddrPortFrom(loopback, 0),
	} {
		if _, _, err := openTCP(t.Context(), m, local, policy(0)); err == nil {
			t.Errorf("Open(%v) = %v", local, err)
		}
	}
	if n := gw.counts().received; n != 0 {
		t.Fatalf("received %d requests for invalid addresses", n)
	}
}
