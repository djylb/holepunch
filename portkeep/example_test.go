package portkeep_test

import (
	"context"
	"fmt"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/portkeep"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/stun"
)

// ExampleListenTCP keeps a TCP port open and tells where it is reachable. It
// is only compiled: it needs servers outside.
func ExampleListenTCP() {
	ctx := context.Background()
	port, err := portkeep.ListenTCP(ctx, portkeep.Config{
		Network:   holepunch.SystemNetwork(),
		Observers: stun.DefaultTCPServers(),
		Checkers:  []string{"check.example.net:3479"}, // runs a portkeep.Checker
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = port.Close() }()
	// Serve connections on port, a net.Listener, and follow its state:
	for {
		state, changed := port.State()
		if state.Reachable == protocol.TriTrue {
			fmt.Println("strangers reach", state.Outside)
		}
		<-changed
	}
}
