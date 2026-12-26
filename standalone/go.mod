module github.com/djylb/holepunch/standalone

go 1.26.0

require (
	github.com/djylb/holepunch v0.0.0-20261226214312-dc8119b88b03
	github.com/djylb/lifecycle v0.0.0-20261226214225-b50d6c164721
	github.com/djylb/timeshim v0.0.0-20261226205645-6311094b8b86
	github.com/quic-go/quic-go v0.67.0
)

require (
	github.com/djylb/netmon v0.0.0-20261226214225-4e2a843a3cbc // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/djylb/holepunch => ..
