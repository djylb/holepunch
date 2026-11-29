package coord

import (
	"strings"
	"testing"
	"time"
)

// The write deadlines, bursts and the session deadlines
// cannot be lifted: a negative value fails newEngine. Negative counts and rates
// remove their limit, and negative ConfirmLinger and ResultGrace end the
// session early.
func TestNegativeSettings(t *testing.T) {
	bad := map[string]engineConfig{

		"WriteTimeout":      {Limits: Limits{WriteTimeout: -1}},
		"AbortTimeout":      {Limits: Limits{AbortTimeout: -1}},
		"NewSessions.Burst": {Limits: Limits{NewSessions: Rate{Burst: -1}}},
		"FrameRate.Burst":   {Limits: Limits{FrameRate: Rate{Burst: -1}}},
		"BindTimeout":       {TTL: TTLConfig{BindTimeout: -1}},
		"ReportSlack":       {TTL: TTLConfig{ReportSlack: -1}},
		"ReadyTimeout":      {TTL: TTLConfig{ReadyTimeout: -1}},
		"PunchSlack":        {TTL: TTLConfig{PunchSlack: -1}},
	}
	for name, cfg := range bad {
		cfg.NoObserver = true
		if _, err := newSettings(cfg); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	ok := engineConfig{NoObserver: true,
		Limits: Limits{MaxSessions: -1, MaxKeys: -1, FramesPerLink: -1, ObserverQueue: -1, MaxPending: -1, NewSessions: Rate{PerSec: -1}, MaxPerInitiatorKey: -1, PacketsPerMinute: [2]int{-1, -1}},
		TTL:    TTLConfig{ConfirmLinger: -1, ResultGrace: -1, BindTimeout: time.Hour}}
	s, err := newSettings(ok)
	if err != nil {
		t.Fatal(err)
	}
	if s.limits.MaxPending != -1 || s.limits.NewSessions.PerSec != -1 || s.limits.MaxSessions != -1 || s.limits.MaxKeys != -1 ||
		s.limits.ObserverQueue != -1 || s.limits.FramesPerLink != -1 {
		t.Errorf("limits %+v", s.limits)
	}
}
