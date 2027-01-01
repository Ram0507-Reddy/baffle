package pq

import (
	"crypto/tls"
	"testing"
)

func TestPostQuantumTLSConfig(t *testing.T) {
	cfg := NewPostQuantumTLSConfig()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 minimum, got %x", cfg.MinVersion)
	}
	if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768 first in CurvePreferences")
	}
}
