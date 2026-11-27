package mod

import (
	"context"
	"net"
	tm "time"
)

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func spin() {
	go spin()                // want "nobarego"
	tm.Sleep(tm.Millisecond) // want "nosleep"
	sleep := tm.Sleep        // want "nosleep"
	_ = sleep
}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func dial(ctx context.Context) {
	c, err := net.ListenPacket("udp", ":0") // want "nodirectnet"
	if err == nil {
		_ = c.Close()
	}
	var d net.Dialer // want "nodirectnet"
	_ = d
	lc := &net.ListenConfig{} // want "nodirectnet"
	_ = lc
	_, _ = net.DefaultResolver.LookupNetIP(ctx, "ip", "example.com") // want "nodirectnet"
	_, _ = net.InterfaceAddrs()                                      // want "nodirectnet"
	_ = net.JoinHostPort("a", "1")
}

// The checker inspects this package declaration even when it has no readers.
//
//goland:noinspection GoUnusedGlobalVariable
var globalDial = net.Dial // want "nodirectnet"

// The checker parses this fixture function without calling it.
// systemListen is the OS implementation of Network.ListenPacket.
//
//holepunch:netimpl
//goland:noinspection GoUnusedFunction
func systemListen() {
	c, err := net.ListenUDP("udp", nil)
	if err == nil {
		_ = c.Close()
	}
	go func() {}() // want "nobarego"
}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func shadowed(net fakeNet, tm fakeTime) {
	_ = net.ListenPacket()
	tm.Sleep()
}

type fakeNet struct{}

func (fakeNet) ListenPacket() error { return nil }

type fakeTime struct{}

func (fakeTime) Sleep() {}

// The checker inspects this field declaration without constructing the type.
// A Dialer field type is a declaration, not network use.
//
//goland:noinspection GoUnusedType
type dialerHolder struct {
	d *net.Dialer
}

// The checker parses this fixture function without calling it.
//
//holepunch:callbak // want "directive"
//goland:noinspection GoUnusedFunction
func typo() {}

// The checker parses this fixture function without calling it.
//
//holepunch:netimpl extra // want "directive"
//goland:noinspection GoUnusedFunction
func withArgument() {}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func misplaced() {
	//holepunch:callback // want "directive"
	_ = 1
}
