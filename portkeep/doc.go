// Package portkeep holds a TCP or UDP port open through a NAT for as long as
// the program runs, and finds out honestly whether strangers get in.
//
// Stability: experimental. The API may change in any release.
//
// # Keeping a port
//
// [ListenTCP] and [ListenUDP] bind one local port that both listens and
// sends. From that port they talk to STUN servers, the observers, which
// makes the NAT map the port to an outside address, keeps the mapping alive
// and tells what the address is. Whoever connects to that address arrives at
// the listener — if the NAT lets strangers in, which many do not.
//
// Two observers are in use at a time when Config names two, so that losing
// one does not lose the port; a failed one is replaced by the next. With a
// portmapper.Mapper the router above is first asked to forward the port, and
// the way out then goes through that mapping: this is what a port behind a
// router that itself sits behind the provider's NAT needs. The kept port
// follows the host to a new address when Config.Local names none.
//
// [TCP.State] and [UDP.State] return everything known and a channel that is
// closed at the next change: a lost, replaced or changed mapping, another
// observer, a new verdict. When an address is lost, State says so at once,
// before a new one is known. An address is lost when no observer is left
// that sees it: a closed connection is noticed at once, a silent end after
// at most Config.Interval plus Config.Timeout.
//
// # Reachable or not
//
// An observer sees an address, but cannot tell whether anyone else gets in:
// a NAT may admit only the addresses the port has contacted. That takes a
// test from an address it never contacted. [Checker] is that test's server
// and Config.Checkers names the servers to ask. State.Reachable becomes true
// only after a probe from such an address arrived at this very port, false
// after the checker could not get in, and is unknown in every other case:
// without a checker, when the checker shares an address with an observer or
// sits behind the same NAT, when something else answers in the port's place,
// or when the checker does not answer.
//
// A program that opens its port itself, with a mapping by package portmapper
// for example, gets the same verdict from an [Asker]. It shows the Asker what
// comes in, which picks the probe out.
//
// State.Fixed tells whether two observers see the same address. When they do
// not, the address depends on the destination and strangers need luck.
//
// # Ownership
//
// The kept port owns its sockets, connections and goroutines and the opening
// in the router until Close, which removes them all. Accepted connections
// belong to the caller and survive Close. The Network, the Mapper and the
// functions in Config belong to the caller, who closes the Mapper after the
// port. Config.ListenTCP needs a system where a port can listen and dial at
// once: Linux, macOS and Windows with tcpsock; elsewhere ListenTCP fails
// with an error matching errors.ErrUnsupported. ListenUDP works everywhere.
package portkeep
