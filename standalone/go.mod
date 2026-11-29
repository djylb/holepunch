module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261129033612-a31575ddeff7
	github.com/djylb/holepunch/quicpath v0.0.0-20261129033612-a31575ddeff7
	github.com/djylb/lifecycle v0.0.0-20261129025253-384711f57b41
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
