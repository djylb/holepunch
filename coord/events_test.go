package coord

import "testing"

func TestObserverQueueUnlimited(t *testing.T) {
	d := &dispatcher{wake: make(chan struct{}, 1), limit: -1, dropped: func() { t.Error("event dropped") }}
	for range defObserverQueue + 1 {
		d.emit(event{Kind: evCreated})
	}
	for range defObserverQueue + 1 {
		ev, ok := d.pop()
		if !ok || ev.Kind != evCreated {
			t.Fatalf("event = %v, %v", ev.Kind, ok)
		}
	}
	if _, ok := d.pop(); ok {
		t.Fatal("queue was not drained")
	}
}
