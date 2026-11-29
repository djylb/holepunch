module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261129051607-809b8a1cde06
	github.com/djylb/holepunch/quicpath v0.0.0-20261129051607-809b8a1cde06
	github.com/djylb/lifecycle v0.0.0-20261129073351-ea35518c67ed
	github.com/djylb/timeshim v0.0.0-20261129010139-fb420a78a208
	github.com/quic-go/quic-go v0.65.0
)

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace (
	github.com/djylb/holepunch => ..
	github.com/djylb/holepunch/quicpath => ../quicpath
)
