package portmapper

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
)

func TestList(t *testing.T) {
	entries := map[mappedPort]upnpEntry{
		{tcp, 80}:   {internal: "192.168.7.20:8080", desc: "web <1>"},
		{tcp, 443}:  {internal: "nas:443", desc: strings.Repeat("ü", 200), lease: 30},
		{udp, 80}:   {internal: "192.168.7.21:80", lease: 3600},
		{udp, 5000}: {internal: "192.168.7.21:5001", desc: "game", lease: 60},
	}
	want := []Mapping{
		{"tcp", 80, netip.MustParseAddrPort("192.168.7.20:8080"), "web <1>", 0},
		{"tcp", 443, netip.AddrPortFrom(netip.Addr{}, 443), strings.Repeat("ü", 128), 30 * time.Second},
		{"udp", 80, netip.MustParseAddrPort("192.168.7.21:80"), "", time.Hour},
		{"udp", 5000, netip.MustParseAddrPort("192.168.7.21:5001"), "game", time.Minute},
	}
	for _, tc := range []struct {
		name string
		igd  func(*fakeIGD)
		want []Mapping
		err  error
	}{
		{"whole", nil, want, nil},
		{"no entry", func(f *fakeIGD) { clear(f.active) }, nil, nil},
		{"ends with invalid arguments", func(f *fakeIGD) { f.listEnd = upnpErrArgs }, want, nil},
		{"ends with a failure", func(f *fakeIGD) { f.listEnd = upnpErrFailed }, want, nil},
		{"index ignored", func(f *fakeIGD) { f.ignoreIndex = true }, want[:1], nil},
		{"breaks off", func(f *fakeIGD) { f.listFailsAt = 2 }, want[:2], ErrRefused},
		{"no such action", func(f *fakeIGD) { f.noLookup = true }, nil, ErrNoList},
		{"uplink down", func(f *fakeIGD) { f.external = "" }, want, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			igd := newFakeIGD(t, svcIGD1)
			igd.set(func(f *fakeIGD) {
				maps.Copy(f.active, entries)
				if tc.igd != nil {
					tc.igd(f)
				}
			})
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{igd: igd})
			got, err := m.List(t.Context(), loopback)
			if !slices.Equal(got, tc.want) || !errors.Is(err, tc.err) {
				t.Fatalf("List() = %+v, %v; want %+v, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestListBounded(t *testing.T) {
	igd := newFakeIGD(t, svcIGD1)
	igd.set(func(f *fakeIGD) {
		for i := range maxListed + 1 {
			f.active[mappedPort{tcp, uint16(i + 1)}] = upnpEntry{internal: "192.168.7.20:" + strconv.Itoa(i+1)}
		}
	})
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{igd: igd})
	svc, err := m.upnpService(t.Context(), route{loopback, loopback})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := svc.list(t.Context(), testkit.WaitBound(t)); len(got) != maxListed || err == nil {
		t.Fatalf("%d mappings, %v", len(got), err)
	}
}

// TestListUnsupported tells a gateway that cannot list from one that is not
// there.
func TestListUnsupported(t *testing.T) {
	gw := newFakeGW(t)
	gw.set(func(f *fakeGW) { f.pcpMode = serveUnsupported })
	m := newTestMapper(t, Config{AttemptTimeout: 300 * time.Millisecond}, testEnv{gw: gw})
	if _, err := m.List(t.Context(), loopback); !errors.Is(err, ErrNoList) || !errors.Is(err, ErrNoAnswer) {
		t.Errorf("NAT-PMP only: %v", err)
	}
	gw.set(func(f *fakeGW) { f.natMode = serveUnsupported })
	if _, err := m.List(t.Context(), loopback); errors.Is(err, ErrNoList) || !errors.Is(err, ErrNoAnswer) {
		t.Errorf("nothing: %v", err)
	}
	if _, err := m.List(t.Context(), device6); !errors.Is(err, ErrNoList) {
		t.Errorf("IPv6: %v", err)
	}
}
