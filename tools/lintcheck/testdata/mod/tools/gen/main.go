// Command gen is a tool, not library: never reported.
package main

import (
	"net"
	"time"
)

var calls int

func main() {
	calls++
	go main()
	time.Sleep(1)
	if c, err := net.Dial("udp", "x:1"); err == nil {
		_ = c.Close()
	}
}
