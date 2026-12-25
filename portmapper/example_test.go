package portmapper_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
)

// osNetwork stands in for holepunch.SystemNetwork(), which is what a real
// caller passes as Config.Network.
type osNetwork struct{}

func (osNetwork) ListenPacket(ctx context.Context, network string, laddr netip.AddrPort, _ string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, laddr.String())
}

func (osNetwork) OutboundAddr(ctx context.Context, network string) (netip.Addr, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, "192.0.2.1:9") // connecting a UDP socket sends nothing
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), nil
}

// ExampleMapper maps a UDP socket on the local gateway and reports the
// external address to peers; the caller keeps the socket and the release
// function. It is only compiled: it needs a real gateway.
func ExampleMapper() {
	m := portmapper.New(portmapper.Config{Network: osNetwork{}})
	defer func() { _ = m.Close() }() // deletes every mapping still held

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return
	}
	defer func() { _ = pc.Close() }()
	info, release, err := m.Map(ctx, pc, protocol.PortMappingPolicy{LeaseSeconds: 3600})
	if err != nil {
		// No gateway, or none that maps ports: carry on without a mapping.
		fmt.Println("no port mapping:", err)
		return
	}
	defer func() { _ = release() }() // before the socket is closed
	fmt.Printf("peers can reach %s via %s (port_map %+v)\n", info.Internal, info.External, info.Report())
}

// ExampleMapper_Open maps a TCP listener and keeps the lease until the
// caller finishes serving. It is only compiled because it needs a gateway.
func ExampleMapper_Open() {
	m := portmapper.New(portmapper.Config{Network: osNetwork{}})
	defer func() { _ = m.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp4", ":0")
	if err != nil {
		return
	}
	defer func() { _ = ln.Close() }()

	local := ln.Addr().(*net.TCPAddr).AddrPort()
	lease, err := m.Open(ctx, portmapper.Request{Network: "tcp", Internal: local})
	if err != nil {
		fmt.Println("no TCP mapping:", err)
		return
	}
	defer func() { _ = lease.Close() }()
	info, _ := lease.Info()
	fmt.Printf("TCP %s forwards to %s via %s\n", info.External, info.Internal, info.Method)
	// Serve connections on ln. The lease survives the setup deadline.
}

// ExampleLease_Claim insists on an external port, takes over what an earlier
// run left behind and stores what the next one needs. It is only compiled
// because it needs a gateway.
func ExampleLease_Claim() {
	ctx := context.Background()
	m := portmapper.New(portmapper.Config{Network: osNetwork{}, Watch: true})
	defer func() { _ = m.Close() }()

	var stored portmapper.Claim // read from a file, zero in the first run
	lease, err := m.Open(ctx, portmapper.Request{
		Network:      "tcp",
		Internal:     netip.MustParseAddrPort("0.0.0.0:8080"), // follows this host's address
		ExternalPort: 443,
		Exact:        true,
		Description:  "my server",
		Claim:        stored,
	})
	if taken, ok := errors.AsType[*portmapper.PortTakenError](err); ok {
		fmt.Printf("%d belongs to %v %q\n", taken.Port, taken.Holder.Internal, taken.Holder.Description)
	}
	if err != nil {
		return
	}
	defer func() { _ = lease.Close() }()
	for {
		info, changed := lease.Info()
		fmt.Println(info.External, info.Method)
		if b, err := json.Marshal(lease.Claim()); err == nil {
			fmt.Printf("%s\n", b) // to the file
		}
		<-changed
	}
}
