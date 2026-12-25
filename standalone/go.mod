module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261225075250-f2a6115baab9
	github.com/djylb/lifecycle v0.0.0-20261225171941-4e3d09230e74
	github.com/djylb/timeshim v0.0.0-20261225171930-a41869bc9610
	github.com/quic-go/quic-go v0.67.0
)

require (
	github.com/djylb/netmon v0.0.0-20261225171941-2dfd5e3aaa23 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/djylb/holepunch => ..
