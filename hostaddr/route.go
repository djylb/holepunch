package hostaddr

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// The system default gateway lookup is implemented per platform in
// route_*.go as systemGateway. The table parsers live here, free of build
// constraints, so that every platform's parser is tested everywhere.

const maxRouteTableBytes = 8 << 20

var (
	// ErrNoDefaultRoute indicates the routing table contains no usable IPv4 default gateway.
	ErrNoDefaultRoute = errors.New("hostaddr: no IPv4 default route")
	// ErrGatewayInterface indicates the source has no matching interface or default route.
	ErrGatewayInterface = errors.New("hostaddr: no default gateway for source interface")
	// ErrRouteTableTooLarge indicates that the kernel routing table exceeds the lookup limit.
	ErrRouteTableTooLarge = errors.New("hostaddr: route table too large")
	// ErrRouteTableIncomplete indicates an incomplete routing table.
	ErrRouteTableIncomplete = errors.New("hostaddr: incomplete route table")
)

// IPv4Gateway returns the default IPv4 gateway for the interface of local.
// An invalid or unspecified local address selects the system default.
func IPv4Gateway(local netip.Addr) (netip.Addr, error) {
	if !local.IsValid() || local.IsUnspecified() {
		return systemGateway(net.Interface{})
	}
	iface, err := sourceInterface(local)
	if err != nil {
		return netip.Addr{}, err
	}
	return systemGateway(iface)
}

func sourceInterface(local netip.Addr) (net.Interface, error) {
	ifaces, addrs, err := Interfaces()
	if err != nil {
		return net.Interface{}, err
	}
	for i, iface := range ifaces {
		for _, addr := range addrs[i] {
			if addr.Addr() == local.Unmap() {
				return iface, nil
			}
		}
	}
	return net.Interface{}, ErrGatewayInterface
}

func routeResult(best netip.Addr, other bool) (netip.Addr, error) {
	if best.IsValid() {
		return best, nil
	}
	if other {
		return netip.Addr{}, ErrGatewayInterface
	}
	return netip.Addr{}, ErrNoDefaultRoute
}

// parseProcNetRoute returns the gateway of the IPv4 default route with the
// lowest metric from the contents of Linux /proc/net/route:
//
//	Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
//	eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
//
// Addresses are network-order words printed as native integers, so they are
// decoded with the host's byte order.
func parseProcNetRoute(b []byte, iface string) (netip.Addr, error) {
	const (
		rtfUp      = 0x1
		rtfGateway = 0x2
	)
	// procfs terminates every row. A short final line can otherwise look
	// like a complete table whose last (possibly best) route was omitted.
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return netip.Addr{}, ErrRouteTableIncomplete
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	if !sc.Scan() { // header
		if err := sc.Err(); err != nil {
			return netip.Addr{}, fmt.Errorf("%w: %w", ErrRouteTableIncomplete, err)
		}
		return netip.Addr{}, ErrNoDefaultRoute
	}
	var best netip.Addr
	var other bool
	bestMetric := uint64(math.MaxUint64)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		dst, err1 := strconv.ParseUint(f[1], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		flags, err3 := strconv.ParseUint(f[3], 16, 32)
		metric, err4 := strconv.ParseUint(f[6], 10, 32)
		mask, err5 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
			continue
		}
		if dst != 0 || mask != 0 || gw == 0 || flags&(rtfUp|rtfGateway) != rtfUp|rtfGateway || metric >= bestMetric {
			continue
		}
		if iface != "" && f[0] != iface {
			other = true
			continue
		}
		var ip [4]byte
		binary.NativeEndian.PutUint32(ip[:], uint32(gw))
		best, bestMetric = netip.AddrFrom4(ip), metric
	}
	if err := sc.Err(); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %w", ErrRouteTableIncomplete, err)
	}
	return routeResult(best, other)
}

// MIB_IPFORWARDTABLE layout (Windows GetIpForwardTable): a DWORD row count
// followed by MIB_IPFORWARDROW rows of 14 DWORDs. Addresses are in network
// byte order; the other DWORDs are little-endian on every Windows
// architecture.
const (
	ipForwardRowLen    = 56
	ipForwardDestOff   = 0
	ipForwardMaskOff   = 4
	ipForwardNextOff   = 12
	ipForwardMetricOff = 36
)

// parseIPForwardTable returns the next hop of the IPv4 default route with the
// lowest metric from a MIB_IPFORWARDTABLE.
func parseIPForwardTable(b []byte, iface int) (netip.Addr, error) {
	if len(b) < 4 {
		return netip.Addr{}, ErrRouteTableIncomplete
	}
	rows := b[4:]
	n := binary.LittleEndian.Uint32(b)
	if uint64(n) > uint64(len(rows)/ipForwardRowLen) {
		return netip.Addr{}, ErrRouteTableIncomplete
	}
	var best netip.Addr
	var other bool
	bestMetric := uint32(math.MaxUint32)
	for i := range n {
		r := rows[i*ipForwardRowLen : (i+1)*ipForwardRowLen]
		dst := [4]byte(r[ipForwardDestOff:])
		mask := [4]byte(r[ipForwardMaskOff:])
		next := [4]byte(r[ipForwardNextOff:])
		metric := binary.LittleEndian.Uint32(r[ipForwardMetricOff:])
		if dst != [4]byte{} || mask != [4]byte{} || next == [4]byte{} || metric >= bestMetric {
			continue
		}
		if iface != 0 && binary.LittleEndian.Uint32(r[16:]) != uint32(iface) {
			other = true
			continue
		}
		best, bestMetric = netip.AddrFrom4(next), metric
	}
	return routeResult(best, other)
}
