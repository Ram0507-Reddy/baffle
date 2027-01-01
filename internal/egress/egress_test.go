package egress

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestFirewallBlocksLoopbackAndMeta(t *testing.T) {
	blocked := 0
	fw := NewFirewall(true, time.Second, func(string) { blocked++ })
	for _, addr := range []string{"127.0.0.1:80", "169.254.169.254:80", "10.0.0.5:443"} {
		_, err := fw.DialContext(context.Background(), "tcp", addr)
		if !errors.Is(err, ErrBlockedEgress) {
			t.Fatalf("expected ErrBlockedEgress for %s, got %v", addr, err)
		}
	}
	if blocked != 3 {
		t.Fatalf("expected 3 blocked callbacks, got %d", blocked)
	}
}
