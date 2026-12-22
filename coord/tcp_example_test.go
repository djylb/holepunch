package coord_test

import (
	"context"
	"net/netip"

	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/tcppath"
)

func ExampleCoordinateTCP() {
	type pair interface {
		Observations(context.Context, uint16) (coord.TCPPeer, coord.TCPPeer, error)
		StillAuthorized(context.Context, uint16) error
	}
	coordinate := func(ctx context.Context, host *coord.Host, p pair, signals [2]tcppath.Signal) ([]coord.TCPRound, error) {
		return coord.CoordinateTCP(ctx, coord.TCPOptions{
			Signals: signals, Recheck: p.StillAuthorized,
			Introduce: func(ctx context.Context, n uint16) ([2]netip.AddrPort, error) {
				a, b, err := p.Observations(ctx, n)
				if err != nil {
					return [2]netip.AddrPort{}, err
				}
				left, right, err := host.IntroduceTCP(ctx, a, b)
				return [2]netip.AddrPort{left.Remote, right.Remote}, err
			},
		})
	}
	_ = coordinate
}
