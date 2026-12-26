package coord

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/tcppath"
	"github.com/djylb/timeshim"
)

func TestTCPDelays(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		a, b      []time.Duration
		remaining time.Duration
		want      [2]time.Duration
	}{
		{[]time.Duration{10 * ms, 4 * ms, 6 * ms}, []time.Duration{900 * ms, 804 * ms}, time.Second, [2]time.Duration{400 * ms, 0}},
		{[]time.Duration{60 * ms}, []time.Duration{10 * ms}, time.Second, [2]time.Duration{0, 25 * ms}},
		{[]time.Duration{60 * ms}, nil, time.Second, [2]time.Duration{}},
		{[]time.Duration{60 * ms}, []time.Duration{10 * ms}, 25 * ms, [2]time.Duration{}},
	} {
		if got := tcpDelays([2][]time.Duration{tc.a, tc.b}, tc.remaining); got != tc.want {
			t.Errorf("got %v want %v", got, tc.want)
		}
	}
}

func TestTCPDecision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ms = time.Millisecond
		samples := [2][]time.Duration{{14 * ms, 10 * ms, 11 * ms}, {63 * ms, 60 * ms, 61 * ms}}
		var sent [2]time.Time
		var checked []uint16
		var notified bool
		opt := TCPOptions{
			Limits:    tcppath.Limits{Rounds: 2},
			Clock:     timeshim.Or(nil),
			Introduce: func(context.Context, uint16) ([2]netip.AddrPort, error) { return [2]netip.AddrPort{}, nil },
			Recheck:   func(_ context.Context, n uint16) error { checked = append(checked, n); return nil },
		}
		for i := range opt.Signals {
			var pending = tcppath.Message{Kind: tcppath.KindProposal, Reachable: i == 0}
			opt.Signals[i] = tcppath.Signal{
				Send: func(ctx context.Context, m tcppath.Message) error {
					switch m.Kind {
					case tcppath.KindProposal, tcppath.KindReady, tcppath.KindResult:
						t.Errorf("the coordinator sent %+v", m)
					case tcppath.KindStart:
						if m.Round == 1 {
							want := [2]tcppath.Mode{tcppath.Passive, tcppath.Active}
							if m.Mode != want[i] {
								t.Error("wrong evidence direction")
							}
							pending = tcppath.Message{Kind: tcppath.KindReady, Round: m.Round}
						} else if m.Mode != tcppath.Simultaneous {
							t.Error("expected simultaneous")
						}
					case tcppath.KindEcho:
						pending = m
						return timeshim.Sleep(ctx, opt.Clock, samples[i][m.Sequence-1])
					case tcppath.KindTarget:
						sent[i] = opt.Clock.Now()
						pending = tcppath.Message{Kind: tcppath.KindResult, Round: m.Round, Proof: [32]byte{1}}
						if m.Round < 3 {
							pending.Proof[0] += byte(i)
						}
					case tcppath.KindActiveResult:
						if m.Round != 1 || i != 0 || m.Failure != "" || m.Proof != [32]byte{} {
							t.Errorf("wrong active notification %+v", m)
						}
						notified = true
					case tcppath.KindVerdict:
						if m.Commit != (m.Round == 3) || m.Commit == m.Retry {
							t.Error("bad verdict")
						}
					}
					return nil
				},
				Receive: func(context.Context) (tcppath.Message, error) {
					m := pending
					pending = tcppath.Message{Kind: tcppath.KindReady, Round: m.Round}
					return m, nil
				},
			}
		}
		rounds, err := CoordinateTCP(t.Context(), opt)
		if err != nil || !notified || len(rounds) != 3 || !slices.Equal(checked, []uint16{3}) || sent[0].Sub(sent[1]) != 25*ms || rounds[0].Committed || !rounds[2].Committed {
			t.Fatalf("rounds=%+v checked=%v err=%v", rounds, checked, err)
		}
		for _, r := range rounds[1:] {
			for i := range samples {
				if !slices.Equal(r.Samples[i], samples[i]) {
					t.Error("samples not refreshed")
				}
			}
		}
	})
}

func TestTCPSignalFailure(t *testing.T) {
	s := tcppath.Signal{Receive: func(context.Context) (tcppath.Message, error) { panic("broken") }}
	if _, err := s.Read(t.Context(), tcppath.KindProposal, 0); err == nil {
		t.Fatal("panic lost")
	}
	fail := errors.New("closed")
	err := bothTCP(t.Context(), func(ctx context.Context, i int) error {
		if i == 0 {
			return fail
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
}

func TestTCPUnsupportedStopsRounds(t *testing.T) {
	for _, readyFailure := range []bool{false, true} {
		opt := TCPOptions{
			Limits:    tcppath.Limits{Budget: -time.Second, Samples: -1},
			Introduce: func(context.Context, uint16) ([2]netip.AddrPort, error) { return [2]netip.AddrPort{}, nil },
			Recheck:   func(context.Context, uint16) error { panic("unexpected commit") },
		}
		var starts [2]int
		failures := [2]tcppath.Reason{tcppath.ReasonReset, tcppath.ReasonUnsupported}
		for i := range opt.Signals {
			pending := tcppath.Message{Kind: tcppath.KindProposal}
			opt.Signals[i] = tcppath.Signal{
				Send: func(ctx context.Context, m tcppath.Message) error {
					if _, ok := ctx.Deadline(); ok {
						t.Error("unexpected deadline")
					}
					switch m.Kind {
					case tcppath.KindProposal, tcppath.KindReady, tcppath.KindResult:
						t.Errorf("the coordinator sent %+v", m)
					case tcppath.KindStart:
						starts[i]++
						if m.Limits.Budget != -1 || m.Limits.Rounds != 3 || m.Limits.Samples != -1 {
							t.Error(m)
						}
						pending = tcppath.Message{Kind: tcppath.KindReady, Round: 1}
						if readyFailure {
							pending.Failure = failures[i]
						}
					case tcppath.KindTarget:
						pending = tcppath.Message{Kind: tcppath.KindResult, Round: 1, Failure: failures[i]}
					case tcppath.KindVerdict:
						if m.Retry || m.Commit || m.PeerFailure != failures[1-i] {
							t.Error(m)
						}
					case tcppath.KindEcho, tcppath.KindActiveResult:
					}
					return nil
				},
				Receive: func(context.Context) (tcppath.Message, error) { return pending, nil },
			}
		}
		rounds, err := CoordinateTCP(t.Context(), opt)
		if !errors.Is(err, tcppath.ErrExhausted) || len(rounds) != 1 || starts != [2]int{1, 1} || rounds[0].Failure != failures {
			t.Fatal(rounds, starts, err)
		}
	}
}
