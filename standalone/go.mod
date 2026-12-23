module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261214075203-fac8be1e0df8
	github.com/djylb/lifecycle v0.0.0-20261223124754-1a7cd3f3c652
	github.com/djylb/timeshim v0.0.0-20261223124254-40ec49572577
	github.com/quic-go/quic-go v0.67.0
)

require (
	github.com/djylb/netmon v0.0.0-20261223124754-a600b70b15da // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/djylb/holepunch => ..
