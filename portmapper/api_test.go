package portmapper

import (
	"context"
	"net"
	"slices"
	"testing"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
)

// portMapper is holepunch.PortMapper, declared here
// because this package must not import the client runtime. *Mapper satisfies
// it with no glue.
type portMapper interface {
	Map(ctx context.Context, conn net.PacketConn, policy protocol.PortMappingPolicy) (info protocol.PortMappingInfo, release func() error, err error)
}

var _ portMapper = (*Mapper)(nil)

// TestExportedAPI pins the exported surface of this package.
func TestExportedAPI(t *testing.T) {
	want := []string{
		"Claim", "Config", "ErrAddressFamily", "ErrDisabled", "ErrNoAddress", "ErrNoAnswer", "ErrNoGateway", "ErrNoList", "ErrNoService", "ErrRefused", "ErrUnsupported",
		"Gateway", "GatewayID", "GatewayID.Same", "Lease", "Lease.Claim", "Lease.Close", "Lease.Done", "Lease.Info", "Lease.Leave", "Mapper", "Mapper.Close", "Mapper.CurrentMapping", "Mapper.List", "Mapper.Map", "Mapper.Open", "Mapper.Probe", "Mapper.Remove", "Mapping", "MethodStatus",
		"New", "PortTakenError", "PortTakenError.Error", "Request", "SystemGateway",
	}
	consts, others := testkit.ExportedNames(t)
	got := slices.Concat(consts, others)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("exported API = %v, want %v", got, want)
	}
}
