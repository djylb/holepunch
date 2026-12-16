# TCP across two isolated NAT gateways

Run `./e2e/tcpnat/run.sh` from the repository root. Ordinary Go test runs
skip the fixture. Use a Linux test environment that already allows network,
mount and PID namespaces, private mounts and network administration. The
script needs Bash, coreutils, grep, util-linux, iproute2, sysctl, nftables, kernel
bridge, veth and NAT support, and Go with the module dependencies cached.
It builds offline and never requests privileges.

The switch, two gateways, two private peers and coordinator live in fresh
network namespaces. The switch has no uplink. Both gateways share an isolated
IPv4 subnet with the coordinator, so the two observed sources satisfy the
host's private address pairing policy. Only the passive gateway forwards an
inbound port. Its static mapping changes the port and matches its outbound
observation. The active gateway uses outbound SNAT.

Each peer receives fresh test tokens and its authorized candidate through
a private FIFO. The coordinator authenticates two dedicated same-port TCP
observations and calls `Host.IntroduceTCP`. Both peers authenticate the direct
stream, then the coordinator verifies both observation EOFs. The runner waits
for the coordinator to exit and deletes its link before releasing the peers
to exchange and verify a 32 KiB request and transformed response.

Run `./e2e/tcpnat/run.sh simultaneous` to use outbound SNAT on both
gateways with no forwarded port. Both peers then dial using `Simultaneous`
and the same ports used for observation. This checks two port-preserving
Linux gateways. Results can depend on timing and connection tracking.

For a single attempt, only the final script PASS covers the whole fixture.
The private PID and mount namespaces bound the lifetime of child processes
and namespace handles, including on timeout.

## Success-rate matrix

Run in Bash from the repository root with the Linux permissions above.
The optional count defaults to 20 attempts per cell. The command prints
the log path and saves all attempts and summaries outside the checkout.

```bash
set -eo pipefail
log=$(mktemp)
echo "$log"
./e2e/tcpnat/run.sh matrix 20 2>&1 | tee "$log" | grep --line-buffered -E '^(SUMMARY|INCOMPLETE|COMPLETE) '
```

The 19 cells give 380 attempts at the default count. The mapped baseline
uses the usual active/passive fixture without injected delay. Each of the
other three configurations runs both release policies with active/passive
control delays of 5/5, 5/30 and 30/5 ms one way. Both peers dial and neither
gateway forwards an inbound port.

| Configuration | Outbound source ports |
| --- | --- |
| `simultaneous` | Both gateways preserve the local port. |
| `translated` | Both gateways assign different fixed ports, stable across destinations. |
| `dependent` | Both gateways use different ports for the observer and the peer. Both peer-specific SNAT counters must register traffic. |

The coordinator measures each control RTT with a FIFO ping and echo,
adding the configured delay in each direction in user space. It schedules
both introductions from a common start. With `immediate` each introduction
takes just its one-way delay. With `half-rtt` the faster side also waits
half the measured RTT difference. Logs include both RTTs, target delays and
actual FIFO write times in active/passive order. The TCP paths receive no
artificial delay. This measures control timing on an isolated Linux bridge.

The script builds once. Each attempt gets fresh namespaces, conntrack
tables, processes, tickets and a distinct block of seven ports. The matrix
uses a two-second connection budget per role and an eight-second outer
timeout per attempt. It stops launching attempts after eight minutes.
The build has a separate one-minute timeout.

A success requires all three tests to pass, including peer authentication,
observation shutdown and verified bidirectional transfer after coordinator
removal. A `miss` requires both peers to report direct dial refusal, reset
or timeout after checking their introductions. These attempts print Go test
failures and count as zero successes. Skips, setup errors and unexpected
failures stop the matrix with a nonzero exit. Use only complete `SUMMARY`
lines for rates. A complete run also exits nonzero if mapped has any miss
or the destination-dependent control succeeds. The other simultaneous-open
rates have no pass threshold.
