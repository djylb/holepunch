# portmapper

`portmapper` asks the router for the opening with PCP, NAT-PMP or UPnP,
whichever it speaks, and renews it until the lease is closed. Share one
`Mapper` in a process and open as many ports with it as you like.

```go
mapper := portmapper.New(portmapper.Config{
	Network: holepunch.SystemNetwork(),
	Watch:   true, // notice at once that the router restarted or this host moved
})
defer func() { _ = mapper.Close() }()

lease, err := mapper.Open(ctx, portmapper.Request{
	Network:      "tcp",
	Internal:     netip.MustParseAddrPort("0.0.0.0:8080"), // follows this host's address
	ExternalPort: 443,
	Exact:        true, // this port or none; otherwise it is a suggestion
	Description:  "my server",
	Claim:        stored, // of the last run, or the zero value
})
if taken, ok := errors.AsType[*portmapper.PortTakenError](err); ok {
	log.Printf("%d belongs to %v %q", taken.Port, taken.Holder.Internal, taken.Holder.Description)
}
if err != nil {
	return err
}
defer func() { _ = lease.Close() }()
for {
	info, changed := lease.Info()
	log.Println(info.External, info.Method) // External is invalid while the opening is lost
	store(lease.Claim())
	select {
	case <-changed:
	case <-ctx.Done():
		return nil
	}
}
```

- `Lease.Claim` is a small value to store as JSON. After a crash the next run
  takes the opening over with it, or removes it with `Mapper.Remove`. What
  cannot be shown to be yours stays.
- `Lease.Leave` ends a lease before a planned restart: the opening stays in
  the router for the rest of its lifetime, and the call returns the `Claim`
  to store for the next run.
- `Request.SameGateway` ends the lease when the host is in another network,
  for programs that ask their user before they open a port there. By default
  a lease follows the host.
- `Mapper.Probe` opens nothing and tells which methods the router answers,
  its external address and why a method does not work. `GatewayID` tells one
  router from another at the same address.
- `Mapper.List` returns the mappings a UPnP router shows, whoever made them.
  PCP and NAT-PMP cannot list: the error then matches `ErrNoList`.
- A renewal that fails is tried again, and a lost opening comes back by
  itself. Time this machine spent asleep counts, and setting its clock does
  not.

An opening is what the router agreed to. Whether strangers get in, past
another NAT or a firewall, is for `portkeep` to find out.
