# Measure a single authorized pair

Build with `go build ./e2e/tcpmeasure`. Use a fresh, privately distributed
32-byte random binary key file for one run. Keep the key inside the
directory specified by its path. All three processes trust one another
and derive a private issuer and role keys from this file. TLS verifies
the certificate chain and the expected role key. Use the same version
of the tool for all three roles. Use a dedicated coordinator
address and three consecutive unused ports for TCP and UDP, starting at
the base port. TCP uses the base for signaling and the next two ports for
observation. The coordinator must receive connections directly.

Check service health before and after a run. Start with one pair. Stop on
any disturbance. Use an independent, low-priority supervised process for
each role, detached from the terminal with a hard lifetime. Never grant
firewall prompts automatically. This tool requests no leases, changes no
network settings and sends only small verification payloads. Run only
one suite at a time per egress address to preserve the aggregate rate bound.

```bash
tcpmeasure -role coord -key "$KEY" -local "$BIND" -server "$SERVER" -limit 2h
tcpmeasure -role a -key "$KEY" -local "$LOCAL_A" -server "$SERVER" -network home -limit 2h
tcpmeasure -role b -key "$KEY" -local "$LOCAL_B" -server "$SERVER" -network mobile -limit 2h
```

Use numeric addresses of one family. SERVER includes the base port. Use
cloud, lan, home or mobile as the network category. Set `-reachable` only
with known inbound access. An unchanged public IP also supplies evidence.
The coordinator schedules one trial at a time, at least ten seconds apart.
Failure doubles the gap up to five minutes. Never reuse the run key.

The default compare suite shuffles each block of six methods and runs ten
blocks. Use `-suite` with a method name and `-count` for a smaller test or
additional observations of unstable cases, up to 30 total per method.

| Method | Attempt |
| --- | --- |
| U | UDP only |
| T0 | Both inbound directions in order, then one simultaneous round, one echo and no redials |
| T1 | Evidence and fresh simultaneous rounds without listener or redials |
| T3 | T1 with redials |
| T4 | T3 with a listener where supported |
| B | Concurrent U and T4, holding both until verification completes |

For idle probes set `-suite idle` at the coordinator and allow at least
eight hours on all three processes. Each duration gets three fresh
connections. UDP intervals range from 15 seconds to five minutes and TCP
from one minute to an hour.

The coordinator writes one JSON object per completed trial. The random
pair code, family, operating systems, network categories, round outcomes,
port stability, RTT samples, planned waits, timer lateness and local
dispatch lag contain no addresses or keys. Durations are nanoseconds.
Compare successes and failure reasons by pair and family. Retain every
sample and report high and low scheduling-lag groups separately.
