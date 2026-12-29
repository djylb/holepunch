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
	// ErrNoAnswer means that nothing answered the method's requests.
	ErrNoAnswer = errors.New("portmapper: no answer")
	// ErrRefused means that the gateway answered and declined.
	ErrRefused = errors.New("portmapper: refused by the gateway")
	// ErrDisabled means that the gateway has the method, but it is switched off there.
	ErrDisabled = errors.New("portmapper: disabled on the gateway")
	// ErrNoService means that the gateway answered but does not have the method.
	ErrNoService = errors.New("portmapper: no such service on the gateway")
	// ErrAddressFamily means that the method does not exist for the address's family.
	ErrAddressFamily = errors.New("portmapper: not for this address family")
	// ErrNoAddress means that the method works, but the gateway has no usable external
	// address, as when its own uplink is down.
	ErrNoAddress = errors.New("portmapper: gateway has no external address")
	// ErrNoList means that the gateway's methods cannot list what is open.
	ErrNoList = errors.New("portmapper: the gateway cannot list its mappings")
)

// PortTakenError says that an external port cannot be had because another
// mapping has it. [Mapper.Open] returns it, wrapped, for a Request with Exact.
type PortTakenError struct {
	// Holder is the mapping that has the port, as far as the gateway tells:
	// the zero value when it does not. Its Internal may be the address and
	// port of the Request, in a mapping that somebody else made for it.
	Holder Mapping
	// Port is the external port that was wanted.
	Port uint16
	// Offered is the port the gateway opened instead, which has been given
	// back, or zero.
	Offered uint16
}

// Error names the requested port and, when known, its holder or the alternative port.
func (e *PortTakenError) Error() string {
	s := fmt.Sprintf("portmapper: external port %d is taken", e.Port)
	switch {
	case e.Holder != Mapping{}:
		s += fmt.Sprintf(" by %s %q", e.Holder.Internal, e.Holder.Description)
	case e.Offered != 0:
		s += fmt.Sprintf(" (offered %d)", e.Offered)
	}
	return s
}

var (
	errMapperClosed = fmt.Errorf("portmapper: mapper closed: %w", net.ErrClosed)
	errNoNetwork    = errors.New("portmapper: Config.Network is nil")
	errNilConn      = errors.New("portmapper: nil conn")
	errNoSocket     = errors.New("portmapper: no request socket") // never shown: marks the error of a Network
	errOtherGateway = errors.New("portmapper: another gateway has the address now")
	errHeld         = errors.New("portmapper: a Lease holds the opening")
	errNoConn       = errors.New("Network.ListenPacket returned no conn")
	errLeaseClosed  = fmt.Errorf("portmapper: lease closed: %w", net.ErrClosed)
	errNoOpening    = errors.New("portmapper: the lease has no opening to leave")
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

// shareHolder completes the errors about a taken port: one method may know
// what the others do not, and the caller sees the first.
func (e multiError) shareHolder() {
	var holder Mapping
	for _, err := range e {
		if taken, ok := errors.AsType[*PortTakenError](err); ok && taken.Holder != (Mapping{}) {
			holder = taken.Holder
		}
	}
	for _, err := range e {
		if taken, ok := errors.AsType[*PortTakenError](err); ok {
			taken.Holder = holder
		}
	}
}
