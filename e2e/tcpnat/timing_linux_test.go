package tcpnat

import (
	"context"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

// Delay control traffic only. The direct path and both observation sockets
// traverse the real gateways without any added delay.
func controlDelay(t *testing.T, key string) time.Duration {
	t.Helper()
	d, err := time.ParseDuration(os.Getenv("TCPNAT_" + key + "_DELAY"))
	check(t, err)
	if d < 0 {
		t.Fatal("negative control delay")
	}
	return d
}

func waitControl(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// Only one probe is outstanding at a time. Use a separate return FIFO so
// neither observation connection carries control traffic.
func (p *attempt) pong(ctx context.Context) error {
	var probe [1]byte
	if _, err := io.ReadFull(p.signal, probe[:]); err != nil {
		return err
	}
	if err := waitControl(ctx, p.delay); err != nil {
		return err
	}
	// The coordinator already has the FIFO open when it sends a probe.
	f, err := os.OpenFile("/run/pong", os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.Write(probe[:])
	return err
}

func measureRTT(t *testing.T, ctx context.Context, signals [2]*os.File, delay [2]time.Duration) [2]time.Duration {
	t.Helper()
	f, err := os.OpenFile("/run/pong", os.O_RDWR, 0)
	check(t, err)
	defer closeChecked(t, f)
	deadline, _ := ctx.Deadline()
	check(t, f.SetReadDeadline(deadline))
	var rtt [2]time.Duration
	for i, signal := range signals {
		if delay[i] == 0 {
			continue
		}
		probe := []byte{byte(i + 1)}
		start := time.Now()
		check(t, waitControl(ctx, delay[i]))
		_, err = signal.Write(probe)
		check(t, err)
		check(t, expect(f, probe))
		rtt[i] = time.Since(start)
	}
	return rtt
}

func releaseDelays(oneWay, rtt [2]time.Duration, compensate bool) [2]time.Duration {
	if compensate {
		for i := range oneWay {
			oneWay[i] += max(0, rtt[1-i]-rtt[i]) / 2
		}
	}
	return oneWay
}

func introduce(t *testing.T, ctx context.Context, signals [2]*os.File, wire [2][]byte) {
	t.Helper()
	delay := [2]time.Duration{controlDelay(t, "ACTIVE"), controlDelay(t, "PASSIVE")}
	var rtt [2]time.Duration
	if delay != [2]time.Duration{} {
		rtt = measureRTT(t, ctx, signals, delay)
		delay = releaseDelays(delay, rtt, os.Getenv("TCPNAT_RELEASE") == "half-rtt")
	}
	// Both introductions leave at the same logical instant. Deliver in
	// deadline order, without adding the first link's delay to the second.
	first := 0
	if delay[1] < delay[0] {
		first = 1
	}
	var sent [2]time.Duration
	start := time.Now()
	for _, i := range [...]int{first, 1 - first} {
		check(t, waitControl(ctx, time.Until(start.Add(delay[i]))))
		_, err := signals[i].Write(wire[i])
		sent[i] = time.Since(start)
		check(t, err)
	}
	t.Logf("control rtt=%v target=%v fifo_write=%v", rtt, delay, sent)
}

func TestReleaseDelays(t *testing.T) {
	const short, long = 5 * time.Millisecond, 30 * time.Millisecond
	for _, d := range [][2]time.Duration{{short, short}, {short, long}, {long, short}} {
		rtt := [2]time.Duration{2 * d[0], 2 * d[1]}
		if got := releaseDelays(d, rtt, false); got != d {
			t.Errorf("immediate %v: got %v", d, got)
		}
		slow := max(d[0], d[1])
		if got := releaseDelays(d, rtt, true); got != [2]time.Duration{slow, slow} {
			t.Errorf("half-rtt %v: got %v", d, got)
		}
	}
	// Measured RTTs may differ from twice the configured one-way delay.
	rtt := [2]time.Duration{14 * time.Millisecond, 60 * time.Millisecond}
	if got := releaseDelays([2]time.Duration{short, long}, rtt, true); got != [2]time.Duration{28 * time.Millisecond, long} {
		t.Errorf("half-rtt ignored measured delays: %v", got)
	}
}
