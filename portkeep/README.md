# portkeep

`portkeep` binds one local port, listens on it and keeps connections or
flows from the same port to STUN servers alive, so that the NAT keeps the
port mapped. Two observers are in use at a time and failed ones are replaced.

```go
port, err := portkeep.ListenTCP(ctx, portkeep.Config{
	Network:   holepunch.SystemNetwork(),
	Observers: stun.DefaultTCPServers(),
	Checkers:  []string{checkerAddr}, // runs a portkeep.Checker
})
if err != nil {
	return err
}
defer func() { _ = port.Close() }()
go serve(port) // a net.Listener
for {
	state, changed := port.State()
	log.Println(state.Outside, state.Reachable)
	select {
	case <-changed:
	case <-ctx.Done():
		return nil
	}
}
```

`State.Reachable` is true only after a `portkeep.Checker`, at an address the
port never contacted, got in and arrived at this very port. Many NATs map
the port and still admit nobody else: it is then false. Without a checker it
is unknown. `ListenUDP` does the same for a `net.PacketConn`, and
`Config.Mapper` adds a mapping in the router. A `portkeep.Asker` does the same
check for a listener or socket of your own.
