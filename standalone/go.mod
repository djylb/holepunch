module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261214075203-fac8be1e0df8
	github.com/djylb/lifecycle v0.0.0-20261214061345-f58d1a511b48
	github.com/djylb/timeshim v0.0.0-20261210142930-56de6c86212d
	github.com/quic-go/quic-go v0.66.0
)

require (
	github.com/djylb/netmon v0.0.0-20261214061631-aa4bd02aea3d // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/djylb/holepunch => ..
