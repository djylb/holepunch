# TCP across isolated gateways

Run `./e2e/tcpnat/run.sh mapped` or `./e2e/tcpnat/run.sh simultaneous`
from the repository root on a Linux test machine. The script needs Bash,
coreutils, grep, awk, util-linux, iproute2, sysctl, nftables, ethtool,
Go with the module cache populated, bridge, veth, NAT and Linux packet
socket support. The caller must already have network administration and
namespace privileges, including permission to open packet sockets.
The link uses `PACKET_IGNORE_OUTGOING` to prevent forwarding loops.

Each trial has private mount, PID and network namespaces, fresh conntrack
tables and an isolated switch with no uplink. A veth link adds 5 ms each way
between gateways. The coordinator is on the first gateway's side. The
gateways and coordinator share a private subnet. Control delay is injected
separately on the private signaling pipes. Echoes incur a round trip and
target delivery incurs a one-way delay.

Both endpoints use `tcppath.Attempt`. The coordinator runs
`coord.CoordinateTCP` and checks dedicated observation sockets with
`Host.IntroduceTCP`. A successful trial requires matching authentication
proofs, observation EOFs and a verified 32 KiB bidirectional transfer with
half-closes after the coordinator exits and its link is removed.

## Matrix

Run once with a separate log outside the checkout.

```bash
set -eo pipefail
log=$(mktemp)
echo "$log"
./e2e/tcpnat/run.sh matrix 2>&1 | tee "$log" | grep --line-buffered -E '^(SUMMARY|INCOMPLETE|COMPLETE) '
```

There are 29 cells and 1,280 attempts. Each cell has 40 trials except
destination-dependent mapping with 60. Two trials run concurrently with
one Go processor per process. Each uses a distinct block of 14 ports,
a two-second socket budget and an 18-second outer timeout. The matrix
stops launching trials after 30 minutes. Setup, signaling and authentication
errors invalidate the run. Ordinary refusal, reset or timeout after a
verified introduction on both sides counts as a miss. All attempts and
exit codes are logged, including misses.

| Gateway behavior | Variants | Required successes |
| --- | --- | --- |
| Explicit inbound mapping | One passive peer, no delays | 40 |
| Port preservation or stable translation | Immediate and compensated at 5/5, 5/30 and 30/5 ms | At least 36 per compensated cell |
| Destination-dependent translation | Same six cases, both direct SNAT counters checked | 0 |
| Reset on early SYN | Neither option, redial, listen, both | Redial at least 36 and at least 20 more than neither |
| Silent drop | No compensation, first reverse SYN also dropped to exercise kernel retransmission | At least 36 |
| Original tuple refused | First round must fail, second uses fresh ports | At least 36 second-round successes |
| Echo jitter | One sample versus minimum of three | Three samples must win more trials |
| Reachable mapping during reset backoff | Early dialer redials with and without a listener at 5/80 ms | 0 without a listener and at least 36 with one |

The reset, silent, refused-tuple and jitter rows use 5/30 ms. The jitter
test independently adds 30–69 ms to half of the faster side's echoes in expectation. The reset, silent and
refused-tuple cases use no compensation. The stable and dependent controls
disable both listening and redialing to isolate timing. All delay calculations
come from the coordinator. These counts describe the modeled gateways only.

### Isolating the gap after reset

Run just the last two cells with `./e2e/tcpnat/run.sh gap`. Append `redial`
or `both` to select one cell. Both peers use
simultaneous mode with no compensation. The early gateway rejects outgoing
SYNs before confirming the flow and keeps an inbound mapping for the exact
peer tuple. The later endpoint dials once while the first waits 250 ms
before its only redial. Only the early listener changes between cells.
The runner requires one inbound SYN and checks the number of refused
outbound SYNs. A miss requires two refusals. Success requires one refusal
and an accepted stream before the redial. The rejection rule masks out
SYN-ACKs so the listener can complete the handshake.

In this deliberately widened gap, listening succeeded in 40 of 40 trials,
compared with 0 of 40 for redialing alone. In the ordinary early-reset
model, listening added no successes over redialing alone. These results
depend on whether the gateway still forwards the peer's SYN after reset.

For a shared bottleneck experiment the internal link also accepts
`-delay`, `-rate` (bits per second per direction) and `-loss` (drop every
Nth frame). Run it only inside a private test network with veth interfaces
named left and right. Use a separate traffic driver for each policy.
