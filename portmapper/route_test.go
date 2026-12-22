package portmapper

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/djylb/netmon"
)

func TestPickGateway(t *testing.T) {
	gw1, gw2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	gw6 := netip.MustParseAddr("fe80::1%lan0")
	routes := []netmon.DefaultRoute{
		{InterfaceIndex: 1},               // on-link: no gateway
		{Gateway: gw1, InterfaceIndex: 2}, // preferred
		{Gateway: gw2, InterfaceIndex: 3}, // secondary
		{Gateway: gw6, InterfaceIndex: 4, IPv6: true},
	}
	for _, tc := range []struct {
		index int
		want  netip.Addr
		err   error
		ipv6  bool
	}{
		{0, gw1, nil, false},
		{3, gw2, nil, false},
		{4, netip.Addr{}, errGatewayInterface, false},
		{0, gw6, nil, true},
		{4, gw6, nil, true},
		{3, netip.Addr{}, errGatewayInterface, true},
	} {
		got, err := pickGateway(routes, tc.index, tc.ipv6)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("pickGateway(%d) = %v, %v; want %v, %v", tc.index, got, err, tc.want, tc.err)
		}
	}
	if _, err := pickGateway(routes[:1], 0, false); !errors.Is(err, errNoDefaultRoute) {
		t.Errorf("no gateway: %v", err)
	}
}
