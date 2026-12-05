module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261129144115-7c949bd90120
	github.com/djylb/lifecycle v0.0.0-20261205061916-fa30d6065cf3
	github.com/djylb/timeshim v0.0.0-20261129010139-fb420a78a208
	github.com/quic-go/quic-go v0.66.0
)

require (
	github.com/djylb/netmon v0.0.0-20261205092511-f750cfaa8e52 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/djylb/holepunch => ..
