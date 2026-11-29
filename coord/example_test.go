package coord_test

import (
	"context"
	"log"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
)

// The application's authenticated rendezvous supplies the two identities
// and dedicated signals. The first peer can probe while the other joins.
func ExampleHost_Open() {
	serve := func(ctx context.Context, policy holepunch.Policy, left, right coord.Peer) error {
		host, err := coord.NewHost(ctx, coord.HostConfig{Policy: policy})
		if err != nil {
			_ = left.Signal.Close()
			_ = right.Signal.Close()
			return err
		}
		defer func() { _ = host.Close() }()
		pair, err := host.Open(ctx, left, right.ID, coord.PairOptions{})
		if err != nil {
			_ = right.Signal.Close()
			return err
		}
		result, err := pair.Join(right.Signal, coord.JoinOptions{Addresses: right.Addresses})
		if err == nil {
			log.Printf("paired in %d rounds", result.Rounds)
		}
		return err
	}
	_ = serve
}
