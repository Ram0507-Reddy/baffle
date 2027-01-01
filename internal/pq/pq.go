package pq

import "crypto/tls"

// NewPostQuantumTLSConfig returns a TLS 1.3 configuration prioritizing the hybrid
// post-quantum key exchange (X25519MLKEM768) to defend against harvest-now-decrypt-later
// attacks using Go's standard library (zero external dependencies).
func NewPostQuantumTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
	}
}
