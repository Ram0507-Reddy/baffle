package ratelimit

import (
	"testing"
	"time"
)

func TestTokenBucketAllowAndRefill(t *testing.T) {
	l := New(2, 2, 100)
	now := time.Unix(1700000000, 0)

	if !l.Allow("203.0.113.0/24", now) {
		t.Fatalf("expected 1st request allowed")
	}
	if !l.Allow("203.0.113.0/24", now) {
		t.Fatalf("expected 2nd request allowed")
	}
	if l.Allow("203.0.113.0/24", now) {
		t.Fatalf("expected 3rd burst request denied")
	}
	// After 1 second at 2 req/s, tokens should refill.
	if !l.Allow("203.0.113.0/24", now.Add(time.Second)) {
		t.Fatalf("expected refilled request allowed")
	}
}
