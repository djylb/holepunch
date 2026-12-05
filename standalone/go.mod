module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261205095115-684e91f57925
	github.com/djylb/lifecycle v0.0.0-20261205061916-fa30d6065cf3
	github.com/djylb/timeshim v0.0.0-20261129010139-fb420a78a208
	github.com/quic-go/quic-go v0.66.0
)

require (
	github.com/djylb/netmon v0.0.0-20261205140603-d8a9384f2319 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/djylb/holepunch => ..
