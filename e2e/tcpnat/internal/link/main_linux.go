// Command link connects two private TAP devices with independent bounded
// queues. Used only inside the isolated lab. No host routing changes.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

func tap(name string) *os.File {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	req := struct {
		Name  [16]byte
		Flags uint16
		Pad   [22]byte
	}{Flags: syscall.IFF_TAP | syscall.IFF_NO_PI}
	copy(req.Name[:], name)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TUNSETIFF, uintptr(unsafe.Pointer(&req))); e != 0 {
		panic(e)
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
	fmt.Println("received", count)
}

func main() {
	delay := flag.Duration("delay", 5*time.Millisecond, "one-way propagation")
	rate := flag.Int("rate", 0, "bits per second per direction")
	loss := flag.Int("loss", 0, "drop every Nth frame")
	flag.Parse()
	if os.Getenv("TCPNAT_ISOLATED") != "1" {
		panic("requires the private test network")
	}
	a, b := tap("left"), tap("right")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	var wg sync.WaitGroup
	wg.Add(2)
	go forward(a, b, *delay, *rate, *loss, &wg)
	go forward(b, a, *delay, *rate, *loss, &wg)
	fmt.Println("ready")
	<-stop
	a.Close()
	b.Close()
	wg.Wait()
}
