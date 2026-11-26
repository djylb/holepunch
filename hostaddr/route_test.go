package hostaddr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// procRouteHex renders an address the way /proc/net/route prints it on this
// host: the network-order word as a native integer.
func procRouteHex(a string) string {
	ip := netip.MustParseAddr(a).As4()
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(ip[:]))
}

func TestParseProcNetRoute(t *testing.T) {
	row := func(iface, dst, gw string, flags, metric int, mask string) string {
		return fmt.Sprintf("%s\t%s\t%s\t%04X\t0\t0\t%d\t%s\t0\t0\t0\n", iface, procRouteHex(dst), procRouteHex(gw), flags, metric, procRouteHex(mask))
	}
	header := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	any4 := netip.IPv4Unspecified()
	scopedGateway := any4.Next()
	table := header +
		row("eth0", "192.168.1.0", "0.0.0.0", 0x1, 100, "255.255.255.0") + // on-link, no gateway
		row("wg0", any4.String(), scopedGateway.String(), 0x3, 600, any4.String()) + // default, worse metric
		row("eth0", "0.0.0.0", "192.168.1.1", 0x3, 100, "0.0.0.0") + // the default route
		row("eth1", "0.0.0.0", "172.16.0.1", 0x2, 10, "0.0.0.0") + // not up
		row("eth0", "10.1.0.0", "192.168.1.254", 0x3, 0, "255.255.0.0") + // via a gateway, not default
		"eth2\tzz\t0101A8C0\t0003\t0\t0\t1\t00000000\n" + // unparsable destination
		"garbage line\n"
	got, err := parseProcNetRoute([]byte(table), "")
	if err != nil || got != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("parseProcNetRoute() = %s, %v; want 192.168.1.1", got, err)
	}
	got, err = parseProcNetRoute([]byte(table), "wg0")
	if err != nil || got != scopedGateway {
		t.Fatalf("scoped gateway %v, %v", got, err)
	}
	if _, err := parseProcNetRoute([]byte(table), "absent"); !errors.Is(err, ErrGatewayInterface) {
		t.Fatal(err)
	}
	for _, suffix := range []string{"eth0\t", strings.Repeat("x", 1<<17) + "\n"} {
		if _, err := parseProcNetRoute([]byte(table+suffix), ""); !errors.Is(err, ErrRouteTableIncomplete) {
			t.Fatal(err)
		}
	}
	for name, in := range map[string]string{
		"empty":       "",
		"header only": header,
		"no default":  header + row("eth0", "192.168.1.0", "0.0.0.0", 0x1, 100, "255.255.255.0"),
	} {
		if _, err := parseProcNetRoute([]byte(in), ""); !errors.Is(err, ErrNoDefaultRoute) {
			t.Errorf("%s: err = %v, want ErrNoDefaultRoute", name, err)
		}
	}
}

type ipForwardRow struct {
	dst, mask, next string
	metric          uint32
}

// ipForwardTable builds a MIB_IPFORWARDTABLE that declares count rows.
func ipForwardTable(count int, rows ...ipForwardRow) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(count))
	for _, r := range rows {
		e := make([]byte, ipForwardRowLen)
		d, m, n := netip.MustParseAddr(r.dst).As4(), netip.MustParseAddr(r.mask).As4(), netip.MustParseAddr(r.next).As4()
		copy(e[ipForwardDestOff:], d[:])
		copy(e[ipForwardMaskOff:], m[:])
		copy(e[ipForwardNextOff:], n[:])
		binary.LittleEndian.PutUint32(e[ipForwardMetricOff:], r.metric)
		b = append(b, e...)
	}
	return b
}

func TestParseIPForwardTable(t *testing.T) {
	rows := []ipForwardRow{
		{"10.0.0.0", "255.0.0.0", "10.1.1.1", 1},
		{"0.0.0.0", "0.0.0.0", "192.168.0.1", 25},
		{"0.0.0.0", "0.0.0.0", "192.168.50.1", 35},
		{"0.0.0.0", "0.0.0.0", "0.0.0.0", 1}, // on-link default, no next hop
	}
	got, err := parseIPForwardTable(ipForwardTable(len(rows), rows...), 0)
	if err != nil || got != netip.MustParseAddr("192.168.0.1") {
		t.Fatalf("parseIPForwardTable() = %s, %v; want 192.168.0.1", got, err)
	}
	table := ipForwardTable(2, rows[1], rows[2])
	binary.LittleEndian.PutUint32(table[4+16:], 1)
	binary.LittleEndian.PutUint32(table[4+ipForwardRowLen+16:], 2)
	got, err = parseIPForwardTable(table, 2)
	if err != nil || got != netip.MustParseAddr(rows[2].next) {
		t.Fatalf("interface 2 gateway = %v, %v", got, err)
	}
	if _, err := parseIPForwardTable(table, 3); !errors.Is(err, ErrGatewayInterface) {
		t.Fatalf("missing interface: %v", err)
	}
	// A complete default entry cannot validate a truncated table.
	if got, err := parseIPForwardTable(ipForwardTable(1000, rows[1]), 0); !errors.Is(err, ErrRouteTableIncomplete) {
		t.Fatalf("overstated count: %s, %v", got, err)
	}
	for name, b := range map[string][]byte{
		"no rows":    ipForwardTable(0),
		"no default": ipForwardTable(1, rows[0]),
	} {
		if _, err := parseIPForwardTable(b, 0); !errors.Is(err, ErrNoDefaultRoute) {
			t.Errorf("%s: err = %v, want ErrNoDefaultRoute", name, err)
		}
	}
}

// TestSystemGateway runs this platform's real lookup. On a host with an IPv4
// default route it must return a usable address that agrees with an
// independent source: rtnetlink on Linux, route(8) on darwin.
func TestSystemGateway(t *testing.T) {
	got, err := systemGateway(net.Interface{})
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	}
	if errors.Is(err, ErrNoDefaultRoute) {
		t.Skipf("no IPv4 default route here: %v", err)
	}
	if err != nil {
		t.Fatalf("systemGateway() = %v", err)
	}
	if !got.Is4() || got.IsUnspecified() {
		t.Fatalf("systemGateway() = %s, want a usable IPv4 address", got)
	}
	t.Logf("default gateway %s", got)
	want, source, ok := referenceGateway(t)
	if !ok {
		return
	}
	if want != got {
		t.Fatalf("systemGateway() = %s, %s says %s", got, source, want)
	}
}

func FuzzRouteTables(f *testing.F) {
	f.Add([]byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"))
	any4 := netip.IPv4Unspecified().String()
	f.Add(ipForwardTable(2, ipForwardRow{any4, any4, netip.IPv4Unspecified().Next().String(), 25}))
	f.Fuzz(func(t *testing.T, b []byte) {
		for name, parse := range map[string]func([]byte) (netip.Addr, error){
			"proc/net/route":     func(b []byte) (netip.Addr, error) { return parseProcNetRoute(b, "") },
			"MIB_IPFORWARDTABLE": func(b []byte) (netip.Addr, error) { return parseIPForwardTable(b, 0) },
		} {
			if a, err := parse(b); err == nil && (!a.Is4() || a.IsUnspecified()) {
				t.Fatalf("%s: gateway %s from %x", name, a, b)
			}
		}
	})
}

func BenchmarkParseProcNetRoute(b *testing.B) {
	table := []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n" +
		"eth0\t00000000\t" + procRouteHex(netip.IPv4Unspecified().Next().String()) + "\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := parseProcNetRoute(table, ""); err != nil {
			b.Fatal(err)
		}
	}
}
