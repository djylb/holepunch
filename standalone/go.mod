module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261214075203-fac8be1e0df8
	github.com/djylb/lifecycle v0.0.0-20261221041745-b9e57f9aa0ab
	github.com/djylb/timeshim v0.0.0-20261220195132-5e55432e8dd1
	github.com/quic-go/quic-go v0.66.0
)

require (
	github.com/djylb/netmon v0.0.0-20261221041840-1bc5eddfbd20 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/djylb/holepunch => ..
