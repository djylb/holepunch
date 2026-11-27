package coord

import (
	"context"
	"testing"

	"github.com/djylb/holepunch/protocol"
)

func TestResultSnapshots(t *testing.T) {
	s := &session{done: make(chan struct{})}
	close(s.done)
	mode := protocol.MapEIM
	s.result.Store(&sessionResult{Labels: map[string]string{"pair": "original"}, Clients: [2]*clientFinal{{Traits: []protocol.TraitsUpdate{{Mapping: &mode}}}}})
	got, _ := s.Result()
	got.Labels["pair"] = "changed"
	*got.Clients[0].Traits[0].Mapping = protocol.MapADM
	next, err := s.Wait(context.Background())
	if err != nil || next.Labels["pair"] != "original" || *next.Clients[0].Traits[0].Mapping != protocol.MapEIM {
		t.Fatalf("snapshot changed: %+v, %v", next, err)
	}
}

func TestHandoverEvidenceCounters(t *testing.T) {
	var c counters
	c.record(&sessionResult{Outcome: outcomeSucceeded, Confirmed: [2]bool{true}})
	c.record(&sessionResult{Outcome: outcomeSucceeded, Confirmed: [2]bool{true, true}, Clients: [2]*clientFinal{
		{OK: true, Path: &protocol.PathInfo{ConfirmedBy: protocol.ConfirmedByQuiet}}, {OK: true},
	}})
	got := c.snapshot()
	if got.HalfConfirmed != 1 || got.BothHandedOver != 1 || got.QuietHandover != 1 {
		t.Fatalf("one-sided %d, two handovers %d, quiet %d", got.HalfConfirmed, got.BothHandedOver, got.QuietHandover)
	}
}
