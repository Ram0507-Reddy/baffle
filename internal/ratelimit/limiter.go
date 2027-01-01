package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens   float64
	lastRefill time.Time
}

// Limiter is a bounded, thread-safe per-key token-bucket rate limiter.
type Limiter struct {
	ratePerSec float64
	burst      float64
	maxKeys    int

	mu      sync.Mutex
	buckets map[string]*bucket
}

func New(ratePerSec float64, burst int, maxKeys int) *Limiter {
	if ratePerSec <= 0 {
		ratePerSec = 20
	}
	if burst <= 0 {
		burst = 40
	}
	if maxKeys <= 0 {
		maxKeys = 50000
	}
	return &Limiter{
		ratePerSec: ratePerSec,
		burst:      float64(burst),
		maxKeys:    maxKeys,
		buckets:    make(map[string]*bucket),
	}
}

// Allow consumes one token for key and returns true if the request is within budget.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
		b = &bucket{tokens: l.burst, lastRefill: now}
		l.buckets[key] = b
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.ratePerSec
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastRefill = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
