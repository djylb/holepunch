package portmapper

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// web is the request of these tests: port 80 of this host.
func web(exact bool, methods ...protocol.PortMapMethod) Request {
	return Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80), Exact: exact, Policy: policy(600, methods...)}
}

func wantTaken(t *testing.T, err error, want PortTakenError) {
	t.Helper()
	if taken, ok := errors.AsType[*PortTakenError](err); !ok || *taken != want {
		t.Fatalf("error = %v, want %+v", err, want)
	}
}

// TestExactPortElsewhere: a gateway that opens another port gets it back, and
// what UPnP knows of the holder is in the error, whichever method failed
// first.
func TestExactPortElsewhere(t *testing.T) {
	gw, igd := newFakeGW(t), newFakeIGD(t, svcIGD2)
	gw.set(func(f *fakeGW) { f.taken = map[uint16]bool{80: true} })
	igd.set(func(f *fakeIGD) {
		f.active[mappedPort{tcp, 80}] = upnpEntry{internal: "192.168.7.20:8080", desc: "nas"}
	})
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, igd: igd})
	_, err := m.Open(t.Context(), web(true))
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("Open() = %v", err)
	}
	wantTaken(t, err, PortTakenError{
		Port: 80, Offered: 40001,
		Holder: Mapping{Network: "tcp", ExternalPort: 80, Internal: netip.MustParseAddrPort("192.168.7.20:8080"), Description: "nas"},
	})
	testkit.WaitFor(t, "the other ports given back", func() bool { return gw.active() == 0 })
	if adds, _, deletes, active := igd.counts(); adds != 0 || deletes != 0 || active != 1 {
		t.Errorf("UPnP: %d added, %d deleted, %d left", adds, deletes, active)
	}
}

func TestExactPortUPnP(t *testing.T) {
	for _, tc := range []struct {
		name   string
		held   upnpEntry
		igd    func(*fakeIGD)
		holder string // address of the holder in the error, none when unknown
	}{
		{"another device", upnpEntry{internal: "192.168.7.20:80", desc: "nas"}, nil, "192.168.7.20:80"},
		{"another device with our name", upnpEntry{internal: "192.168.7.20:80", desc: upnpMappingDescription}, nil, "192.168.7.20:80"},
		{"a mapping made by hand", upnpEntry{internal: "127.0.0.1:80", desc: "web"}, nil, "127.0.0.1:80"},
		{"overwriting gateway", upnpEntry{internal: "192.168.7.20:80", desc: "nas"}, func(f *fakeIGD) { f.overwrites = true }, "192.168.7.20:80"},
		{"gateway that does not tell", upnpEntry{internal: "192.168.7.20:80", desc: "nas"}, func(f *fakeIGD) { f.noLookup = true }, ""},
	} {
		for _, svc := range []string{svcIGD1, svcIGD2} {
			t.Run(tc.name+" "+svc[len(svc)-1:], func(t *testing.T) {
				igd := newFakeIGD(t, svc)
				port := mappedPort{tcp, 80}
				igd.set(func(f *fakeIGD) {
					f.active[port] = tc.held
					if tc.igd != nil {
						tc.igd(f)
					}
				})
				m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{igd: igd})
				_, err := m.Open(t.Context(), web(true, protocol.PortMapUPnP))
				want := PortTakenError{Port: 80}
				if tc.holder != "" {
					want.Holder = Mapping{Network: "tcp", ExternalPort: 80, Internal: netip.MustParseAddrPort(tc.holder), Description: tc.held.desc}
				}
				wantTaken(t, err, want)

				// Without Exact it gets another port and leaves this one alone.
				l, err := m.Open(t.Context(), web(false, protocol.PortMapUPnP))
				if err != nil {
					t.Fatal(err)
				}
				if info, _ := l.Info(); info.External.Port() == 80 || info.External.Port() == 0 {
					t.Errorf("Info() = %+v", info)
				}
				if err := l.Close(); err != nil {
					t.Error(err)
				}
				igd.set(func(f *fakeIGD) {
					if len(f.active) != 1 || f.active[port] != tc.held {
						t.Errorf("left: %v", f.active)
					}
				})
			})
		}
	}
}

// TestExactPortLost: a lease that loses its port to somebody else says so at
// once, takes no other one and gets the port back when it is free.
func TestExactPortLost(t *testing.T) {
	gw, igd := newFakeGW(t), newFakeIGD(t, svcIGD1)
	port := mappedPort{tcp, 80}
	for _, tc := range []struct {
		method     protocol.PortMapMethod
		lose, free func()
	}{
		{protocol.PortMapPCP, func() {
			gw.set(func(f *fakeGW) { clear(f.pcpActive); f.taken = map[uint16]bool{80: true} })
		}, func() { gw.set(func(f *fakeGW) { f.taken = nil }) }},
		{protocol.PortMapUPnP, func() {
			igd.set(func(f *fakeIGD) { f.active[port] = upnpEntry{internal: "192.168.7.20:80"} })
		}, func() { igd.set(func(f *fakeIGD) { clear(f.active) }) }},
	} {
		t.Run(string(tc.method), func(t *testing.T) {
			fc := timeshim.NewFake(time.Unix(0, 0))
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, igd: igd, clk: fc})
			l, err := m.Open(t.Context(), web(true, tc.method))
			if err != nil {
				t.Fatal(err)
			}
			first, changed := l.Info()
			tc.lose()
			waitPending(t, fc)
			fc.AdvanceToNext()
			waitChanged(t, changed)
			info, changed := l.Info()
			if info.External.IsValid() {
				t.Fatalf("after the loss: %+v", info)
			}
			if gw.active() != 0 {
				t.Error("the other port was kept")
			}
			tc.free()
			waitPending(t, fc)
			fc.AdvanceToNext()
			waitChanged(t, changed)
			if info, _ = l.Info(); info != first {
				t.Fatalf("back: %+v, want %+v", info, first)
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestUPnPOwnEntryRecognized: gateways that show a mapping differently from
// how it was asked for do not keep it from being renewed and deleted.
func TestUPnPOwnEntryRecognized(t *testing.T) {
	for name, quirk := range map[string]func(*fakeIGD){
		"description cut":     func(f *fakeIGD) { f.maxDesc = 4 },
		"names, not ours":     func(f *fakeIGD) { f.showName = "UPnP" },
		"lease as bad value":  func(f *fakeIGD) { f.permanentOnly, f.permanentCode = true, upnpErrArgs },
		"entries not shown":   func(f *fakeIGD) { f.noLookup = true },
		"entries overwritten": func(f *fakeIGD) { f.overwrites = true },
	} {
		t.Run(name, func(t *testing.T) {
			igd := newFakeIGD(t, svcIGD1)
			igd.set(quirk)
			fc := timeshim.NewFake(time.Unix(0, 0))
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{igd: igd, clk: fc})
			l, err := m.Open(t.Context(), web(true, protocol.PortMapUPnP))
			if err != nil {
				t.Fatal(err)
			}
			waitPending(t, fc)
			fc.AdvanceToNext()
			waitPending(t, fc)
			if info, _ := l.Info(); info.External.Port() != 80 {
				t.Errorf("after the renewal: %+v", info)
			}
			if err := l.Close(); err != nil {
				t.Error(err)
			}
			if adds, renews, deletes, active := igd.counts(); adds != 1 || renews != 1 || deletes != 1 || active != 0 {
				t.Errorf("added %d, renewed %d, deleted %d, left %d", adds, renews, deletes, active)
			}
		})
	}
}

func TestExactPortIPv6(t *testing.T) {
	m := newTestMapper(t, Config{}, testEnv{})
	if _, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(device6, 80), ExternalPort: 81, Exact: true, OtherDevice: true}); err == nil {
		t.Fatal("another external port was accepted")
	}
}
