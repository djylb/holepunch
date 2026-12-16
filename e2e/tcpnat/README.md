# TCP across two isolated NAT gateways

Run `./e2e/tcpnat/run.sh` from the repository root. Ordinary Go test runs
skip the fixture. Use a Linux test environment that already allows network,
mount and PID namespaces, private mounts and network administration. The
script needs Bash, coreutils, util-linux, iproute2, sysctl, nftables, kernel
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

Only the final script PASS covers the whole fixture for the selected mode.
The private PID and mount namespaces bound the lifetime of child processes
and namespace handles, including on timeout.
