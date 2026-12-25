module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261225174525-89df8bbb891c
	github.com/djylb/lifecycle v0.0.0-20261225174533-383341ccafd1
	github.com/djylb/timeshim v0.0.0-20261225173207-65a8d66db61f
	github.com/quic-go/quic-go v0.67.0
)

require (
	github.com/djylb/netmon v0.0.0-20261225174533-96869e38f2ec // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/djylb/holepunch => ..
