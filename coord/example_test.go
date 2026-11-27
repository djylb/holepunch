package coord_test

import (
	"context"
	"log"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
)

// The application's authenticated rendezvous supplies the two identities
// and dedicated signals. Pair takes ownership of both signals on entry.
func ExampleHost_Pair() {
	serve := func(ctx context.Context, policy holepunch.Policy, left, right coord.Peer) error {
		host, err := coord.NewHost(ctx, coord.HostConfig{Policy: policy})
		if err != nil {
			_ = left.Signal.Close()
			_ = right.Signal.Close()
			return err
		}
		defer func() { _ = host.Close() }()
		result, err := host.Pair(ctx, left, right, coord.PairOptions{})
		if err == nil {
			log.Printf("paired in %d rounds", result.Rounds)
		}
		return err
	}
	_ = serve
}
