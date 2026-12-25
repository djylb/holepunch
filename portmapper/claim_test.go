package portmapper

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
)

// crash opens req and forgets the lease without closing it, like a program
// that died, and returns the Claim as it was stored.
func crash(t *testing.T, m *testMapper, req Request) Claim {
	t.Helper()
	l, err := m.Open(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	l.cancel()
	<-l.done
	m.forget(l)
	b, err := json.Marshal(l.Claim())
	if err != nil {
		t.Fatal(err)
	}
	var c Claim
	if err := json.Unmarshal(b, &c); err != nil || c != l.Claim() {
		t.Fatalf("Claim %+v came back as %+v, %v", l.Claim(), c, err)
	}
	return c
}

func claimEnv(t *testing.T) (*fakeGW, *fakeIGD, *testMapper) {
	t.Helper()
	gw, igd := newFakeGW(t), newFakeIGD(t, svcIGD2)
	return gw, igd, newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, igd: igd})
}

func TestClaimTakenOver(t *testing.T) {
	for _, method := range preference {
		t.Run(string(method), func(t *testing.T) {
			gw, igd, m := claimEnv(t)
			req := web(false, method)
			req.ExternalPort, req.Description = 8080, "my program"
			c := crash(t, m, req)
			if c.Method != method || c.Internal != req.Internal || c.External.Port() != 8080 || c.Gateway != loopback {
				t.Fatalf("Claim = %+v", c)
			}
			// Every method is allowed now, and still only the claimed one is used.
			req.Claim, req.Policy, req.ExternalPort = c, policy(600), 0
			l, err := m.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if l.Claim() != c {
				t.Errorf("Claim after the takeover = %+v, want %+v", l.Claim(), c)
			}
			adds, renews, _, active := igd.counts()
			if n := gw.counts(); n.pcpCreates+n.natCreates+adds != 1 || n.pcpRenews+n.natRenews+renews != 1 || gw.active()+active != 1 {
				t.Errorf("gateway: %+v, UPnP %d added, %d renewed", n, adds, renews)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			if _, _, _, active := igd.counts(); gw.active()+active != 0 {
				t.Error("left open")
			}
		})
	}
}

func TestRemove(t *testing.T) {
	for _, method := range preference {
		t.Run(string(method), func(t *testing.T) {
			gw, igd, m := claimEnv(t)
			c := crash(t, m, web(false, method))
			for range 2 { // the second time it is gone already
				if err := m.Remove(t.Context(), c); err != nil {
					t.Fatal(err)
				}
				if _, _, _, active := igd.counts(); gw.active()+active != 0 {
					t.Fatal("still open")
				}
			}
		})
	}
}

// TestRemoveLeavesOthers: nothing is removed that is not shown to be the
// claimed opening.
func TestRemoveLeavesOthers(t *testing.T) {
	port := mappedPort{tcp, 80}
	t.Run("PCP nonce", func(t *testing.T) {
		gw, _, m := claimEnv(t)
		c := crash(t, m, web(false, protocol.PortMapPCP))
		c.Nonce[0]++
		if err := m.Remove(t.Context(), c); !errors.Is(err, ErrRefused) || gw.active() != 1 {
			t.Fatalf("Remove() = %v, %d left", err, gw.active())
		}
	})
	for _, tc := range []struct {
		name  string
		entry upnpEntry
		igd   func(*fakeIGD)
		fails bool
	}{
		{"another device", upnpEntry{internal: "192.168.7.20:80", desc: upnpMappingDescription}, nil, false},
		{"another port", upnpEntry{internal: "127.0.0.1:81", desc: upnpMappingDescription}, nil, false},
		{"another description", upnpEntry{internal: "127.0.0.1:80", desc: "web"}, nil, true},
		{"entries not shown", upnpEntry{internal: "127.0.0.1:80", desc: upnpMappingDescription}, func(f *fakeIGD) { f.noLookup = true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, igd, m := claimEnv(t)
			c := crash(t, m, web(false, protocol.PortMapUPnP))
			igd.set(func(f *fakeIGD) {
				f.active[port] = tc.entry
				if tc.igd != nil {
					tc.igd(f)
				}
			})
			if err := m.Remove(t.Context(), c); (err != nil) != tc.fails {
				t.Errorf("Remove() = %v", err)
			}
			igd.set(func(f *fakeIGD) {
				if f.active[port] != tc.entry {
					t.Errorf("left: %v", f.active)
				}
			})
		})
	}
	t.Run("invalid", func(t *testing.T) {
		_, _, m := claimEnv(t)
		good := crash(t, m, web(false, protocol.PortMapPCP))
		for name, spoil := range map[string]func(*Claim){
			"zero":     func(c *Claim) { *c = Claim{} },
			"network":  func(c *Claim) { c.Network = "sctp" },
			"method":   func(c *Claim) { c.Method = "igmp" },
			"gateway":  func(c *Claim) { c.Gateway = netip.Addr{} },
			"internal": func(c *Claim) { c.Internal = netip.AddrPort{} },
		} {
			c := good
			spoil(&c)
			if err := m.Remove(t.Context(), c); err == nil {
				t.Errorf("%s: removed", name)
			}
		}
	})
}

// TestClaimOfAnotherOpening: a leftover that does not fit the request makes
// way for it.
func TestClaimOfAnotherOpening(t *testing.T) {
	for _, method := range preference {
		t.Run(string(method), func(t *testing.T) {
			gw, igd, m := claimEnv(t)
			req := web(true, method)
			req.Claim = crash(t, m, req)
			req.Internal, req.ExternalPort = netip.AddrPortFrom(loopback, 81), 0
			l, err := m.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if info, _ := l.Info(); info.External.Port() != 80 || info.Internal.Port() != 81 {
				t.Errorf("Info() = %+v", info)
			}
			if _, _, _, active := igd.counts(); gw.active()+active != 1 {
				t.Errorf("%d open", gw.active()+active)
			}
		})
	}
}

// TestClaimMethodGone: when the claimed method answers no more, the others
// are asked.
func TestClaimMethodGone(t *testing.T) {
	gw := newFakeGW(t)
	m := newTestMapper(t, Config{AttemptTimeout: 300 * time.Millisecond}, testEnv{gw: gw})
	req := web(false, protocol.PortMapPCP)
	req.Claim = crash(t, m, req)
	req.Policy = policy(0)
	gw.set(func(f *fakeGW) { f.pcpMode = serveUnsupported })
	l, err := m.Open(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := l.Info(); info.Method != protocol.PortMapNATPMP {
		t.Errorf("Info() = %+v", info)
	}
}

// TestRemoveFromAnotherAddress: PCP is told whose opening it is, and NAT-PMP
// cannot be.
func TestRemoveFromAnotherAddress(t *testing.T) {
	n, m, _ := newLAN(t)
	gw := n.gateways[gwA]
	req := Request{Network: "tcp", Internal: netip.AddrPortFrom(hostA, 80), Policy: policy(0, protocol.PortMapPCP)}
	l, err := m.Open(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	l.cancel()
	<-l.done
	m.forget(l)
	c := l.Claim()
	n.set(func(n *lan) { n.host = hostB })
	if err := m.Remove(t.Context(), c); err != nil || gw.active() != 0 {
		t.Fatalf("Remove() = %v, %d left", err, gw.active())
	}
	gw.set(func(f *fakeGW) {
		if f.internal != hostA {
			t.Errorf("removed for %v", f.internal)
		}
	})
	c.Method = protocol.PortMapNATPMP
	if err := m.Remove(t.Context(), c); err == nil {
		t.Error("NAT-PMP removed what it cannot name")
	}
}

// TestHeldOpening: neither Remove nor the Claim of a Request takes an opening
// from another user of the Mapper.
func TestHeldOpening(t *testing.T) {
	for _, method := range preference {
		t.Run(string(method), func(t *testing.T) {
			gw, igd, m := claimEnv(t)
			req := web(false, method)
			leftover := crash(t, m, req)
			req.Claim = leftover
			first, err := m.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Remove(t.Context(), leftover); err == nil {
				t.Error("Remove() took it away")
			}
			req.Internal = netip.AddrPortFrom(loopback, 81)
			second, err := m.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, active := igd.counts()
			if gw.active()+active != 2 {
				t.Errorf("%d open", gw.active()+active)
			}
			for _, l := range []*Lease{first, second} {
				if err := l.Close(); err != nil {
					t.Error(err)
				}
			}
			if err := m.Remove(t.Context(), leftover); err != nil {
				t.Errorf("Remove() after Close = %v", err)
			}
		})
	}
}
