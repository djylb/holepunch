package portkeep

import (
	"net/netip"
	"time"

	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
)

// State says where the kept port can be reached, as far as is known. Unknown
// addresses are the zero value.
type State struct {
	// Outside is where a stranger would connect to. It is unknown while no
	// observer sees the port. An address here does not mean that a stranger
	// gets in: that is Reachable.
	Outside netip.AddrPort
	// Observed is the address and port the observers see the port come from.
	// It differs from Outside when the router maps another external port of
	// the same address.
	Observed netip.AddrPort
	// Other is what the second observer saw when it was not Observed.
	Other netip.AddrPort
	// Local is the bound address and port.
	Local netip.AddrPort
	// Router is the opening in the router above, zero without one. When its
	// external port is not the local port and another NAT stands above the
	// router, what is kept open there leads to a port the router does not
	// forward.
	Router protocol.PortMappingInfo
	// Claim is that of the opening. Store it, and hand it to the next run in
	// Config.Request, which then takes over what a crash left behind. Without
	// an opening it names what may be left in the router: that of
	// Config.Request until it is used, and after Close the port's own if the
	// router did not confirm the removal.
	Claim portmapper.Claim
	// Observer is the server Observed comes from.
	Observer string
	// Generation counts the changes of Outside.
	Generation uint64
	// Confirmed is when an observer last saw the port at Observed. The next query is due
	// an Interval later. A new time alone is not reported as a change.
	Confirmed time.Time
	// Checked is when Reachable was last established.
	Checked time.Time
	// Err says why Outside is unknown.
	Err error
	// RouterErr says why there is no opening in the router.
	RouterErr error
	// CheckErr says why the last check established nothing.
	CheckErr error
	// Fixed says whether two observers at different addresses see the same
	// address: true for a
	// mapping that does not depend on the destination, false for one that
	// does, for a proxy on the way to one of them, or for a host with more
	// than one way out. Other then holds the address that differs.
	// It is unknown while an observer is asked again after a change.
	Fixed protocol.Tri
	// Reachable is true only after an address the port never contacted got
	// in through Outside and arrived at this port, and false only after it
	// could not while observers still saw the port. Everything else is
	// unknown. A change of Outside or of the router's external address makes
	// it unknown again. It says nothing about any other address, or another time.
	Reachable protocol.Tri
}

// same reports whether nothing worth telling differs.
func (s *State) same(o *State) bool {
	return s.Outside == o.Outside && s.Observed == o.Observed && s.Other == o.Other && s.Local == o.Local && s.Router == o.Router && s.Claim == o.Claim &&
		s.Observer == o.Observer && s.Generation == o.Generation && s.Checked.Equal(o.Checked) &&
		s.Fixed == o.Fixed && s.Reachable == o.Reachable &&
		sameError(s.Err, o.Err) && sameError(s.RouterErr, o.RouterErr) && sameError(s.CheckErr, o.CheckErr)
}

func sameError(a, b error) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Error() == b.Error()
}
