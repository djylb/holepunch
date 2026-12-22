// Command link connects two private veth interfaces with independent bounded
// queues. Used only inside the isolated lab. No host routing changes.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/djylb/netmon"
)

// Each veth has a bridge port at its far end. Receive only frames from
// that bridge, never the frames this process injects in the reverse direction.
func linkEnd(name string) *os.File {
	interfaces, err := netmon.Interfaces()
	if err != nil {
		panic(err)
	}
	var index int
	for _, iface := range interfaces {
		if iface.Name == name {
			index = iface.Index
			break
		}
	}
	if index <= 0 {
		panic("missing private link interface")
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	const packetIgnoreOutgoing = 23 // PACKET_IGNORE_OUTGOING, linux/if_packet.h
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetIgnoreOutgoing, 1); err != nil {
		_ = syscall.Close(fd)
		panic(err)
	}
	all := binary.NativeEndian.Uint16([]byte{0, syscall.ETH_P_ALL})
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Ifindex: index, Protocol: all}); err != nil {
		_ = syscall.Close(fd)
		panic(err)
	}
	return os.NewFile(uintptr(fd), name)
}

type frame struct {
	at   time.Time
	data []byte
}

func forward(in, out *os.File, delay time.Duration, rate, loss int, wg *sync.WaitGroup) {
	defer wg.Done()
	q := make(chan frame, 512)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for f := range q {
			if wait := time.Until(f.at); wait > 0 {
				<-time.After(wait)
			}
			if _, err := out.Write(f.data); err != nil {
				return
			}
		}
	}()
	var next time.Time
	count := 0
	for {
		var buf [2048]byte
		n, err := in.Read(buf[:])
		if err != nil {
			break
		}
		count++
		if loss > 0 && count%loss == 0 {
			continue
		}
		now := time.Now()
		if now.After(next) {
			next = now
		}
		if rate > 0 {
			if next.Sub(now) > 40*time.Millisecond {
				continue
			}
			next = next.Add(time.Duration(n*8) * time.Second / time.Duration(rate))
		}
		select {
		case q <- frame{next.Add(delay), buf[:n]}:
		default:
		}
	}
	close(q)
	<-done
	_, _ = fmt.Fprintln(os.Stdout, "received", count)
}

func main() {
	delay := flag.Duration("delay", 5*time.Millisecond, "one-way propagation")
	rate := flag.Int("rate", 0, "bits per second per direction")
	loss := flag.Int("loss", 0, "drop every Nth frame")
	flag.Parse()
	if os.Getenv("TCPNAT_ISOLATED") != "1" {
		panic("requires the private test network")
	}
	a, b := linkEnd("left"), linkEnd("right")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	var wg sync.WaitGroup
	wg.Add(2)
	go forward(a, b, *delay, *rate, *loss, &wg)
	go forward(b, a, *delay, *rate, *loss, &wg)
	if _, err := fmt.Fprintln(os.Stdout, "ready"); err != nil {
		panic(err)
	}
	<-stop
	_ = a.Close()
	_ = b.Close()
	wg.Wait()
}
