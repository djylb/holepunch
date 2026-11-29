package client

import (
	"testing"
	"time"
)

func TestRegistrationRetryDefaults(t *testing.T) {
	retry := registrationRetries()
	for range 2 {
		previous := time.Second
		for attempt := range 12 {
			if got := retry.Next(); got != previous {
				t.Fatalf("attempt %d: wait = %v, want %v", attempt, got, previous)
			}
			previous = min(2*previous, 30*time.Second)
		}
		retry.Reset()
	}
}
