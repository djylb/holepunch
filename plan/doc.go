// Package plan is the contract between holepunch's server coordinator
// (package coord) and a punch planner: the Planner interface and the values
// it reads and returns.
//
// A Planner decides how two clients punch. Classify runs once, when both
// probe reports are in, and turns the merged views of the two sides into a
// Classification: the shared families, the primary family's ladder of round
// variants and its canonical side, or a reason not to punch at all. Round
// runs before every round and turns a RoundInput — the classification, the
// previous rounds' outcomes and the evidence, the time and packet budgets
// left, the current views — into a RoundDecision: each side's per-family
// plan, the round's class and window, or a reason to stop.
//
// Both methods are pure functions of their inputs. The coordinator clamps
// decisions to the protocol limits and the session and per-peer budgets.
// The endpoints validate the proposed targets before issuing probes.
//
// The package depends only on the standard library and protocol. Its values
// are plain data. Clone makes a deep copy.
package plan
