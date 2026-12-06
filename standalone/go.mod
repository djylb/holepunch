module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261205095115-684e91f57925
	github.com/djylb/lifecycle v0.0.0-20261205173731-3e5a5bb8d906
	github.com/djylb/timeshim v0.0.0-20261205172209-dd4a81d840f3
	github.com/quic-go/quic-go v0.66.0
)

require (
	github.com/djylb/netmon v0.0.0-20261206062304-de0089b4e811 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/djylb/holepunch => ..
