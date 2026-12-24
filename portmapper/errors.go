package portmapper

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

var (
	// ErrNoGateway reports that no gateway was found: the default gateway
	// lookup failed or timed out, or the host has no route out, and no
	// UPnP gateway answered either.
	ErrNoGateway = errors.New("portmapper: no gateway found")
	// ErrUnsupported reports that no method the policy allows produced a
	// mapping: nothing answered or the gateway refused, or no method can
	// open such an address. The error also wraps each method's failure.
	ErrUnsupported = errors.New("portmapper: port mapping unavailable")
)

// Why a method does not work. The errors of Open, Map and List and the ones
// in MethodStatus match them where the gateway's behavior is that clear.
var (
	// ErrNoAnswer: nothing answered the method's requests.
	ErrNoAnswer = errors.New("portmapper: no answer")
	// ErrRefused: the gateway answered and declined.
	ErrRefused = errors.New("portmapper: refused by the gateway")
	// ErrDisabled: the gateway has the method, but it is switched off there.
	ErrDisabled = errors.New("portmapper: disabled on the gateway")
	// ErrNoService: the gateway answered but does not have the method.
	ErrNoService = errors.New("portmapper: no such service on the gateway")
	// ErrAddressFamily: the method does not exist for the address's family.
	ErrAddressFamily = errors.New("portmapper: not for this address family")
	// ErrNoAddress: the method works, but the gateway has no usable external
	// address, as when its own uplink is down.
	ErrNoAddress = errors.New("portmapper: gateway has no external address")
	// ErrNoList: the gateway's methods cannot list what is open.
	ErrNoList = errors.New("portmapper: the gateway cannot list its mappings")
)

var (
	errMapperClosed = fmt.Errorf("portmapper: mapper closed: %w", net.ErrClosed)
	errNoNetwork    = errors.New("portmapper: Config.Network is nil")
	errNilConn      = errors.New("portmapper: nil conn")
	errNoConn       = errors.New("Network.ListenPacket returned no conn")
	errRenewStuck   = errors.New("portmapper: renewal did not stop in time; the mapping is left to expire")

	// errDiscoverTimeout is the cause of a Map's discovery deadline.
	errDiscoverTimeout = errors.New("gateway discovery timed out")
	// errNoResponse marks a request that was sent but never answered: the
	// gateway may have acted on it.
	errNoResponse = because(ErrNoAnswer, errors.New("no response from gateway"))

	errGatewayFamily     = errors.New("default gateway is not of the source's address family")
	errNoDefaultRoute    = errors.New("no default route")
	errGatewayInterface  = errors.New("no default gateway for the source's interface")
	errPCPUnsupported    = because(ErrNoService, errors.New("pcp: gateway does not support PCP version 2"))
	errNATPMPUnsupported = because(ErrNoService, errors.New("nat-pmp: gateway does not support NAT-PMP"))
	errNoIGD             = because(ErrNoAnswer, errors.New("upnp: no internet gateway device answered"))
	errBodyTooLarge      = errors.New("upnp: response body too large")
)

// reasonError is err with one of the exported reasons. It prints as err alone.
type reasonError struct{ reason, err error }

func because(reason, err error) error { return &reasonError{reason: reason, err: err} }

func (e *reasonError) Error() string { return e.err.Error() }

func (e *reasonError) Unwrap() []error { return []error{e.reason, e.err} }

// multiError keeps the failure of every method a Map tried. Unlike
// errors.Join it prints on one line, since the text ends up in logs and
// diagnostics.
type multiError []error

func (e multiError) Error() string {
	parts := make([]string, len(e))
	for i, err := range e {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

func (e multiError) Unwrap() []error { return e }
