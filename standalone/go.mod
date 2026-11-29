module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261129133405-7f3896312407
	github.com/djylb/lifecycle v0.0.0-20261129135747-b5e08c334767
	github.com/djylb/timeshim v0.0.0-20261129010139-fb420a78a208
	github.com/quic-go/quic-go v0.66.0
)

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/djylb/holepunch => ..
