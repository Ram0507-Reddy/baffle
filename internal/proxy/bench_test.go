package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"baffle/internal/canary"
	"baffle/internal/config"
	"baffle/internal/tarpit"
	"baffle/internal/telemetry"
)

func BenchmarkProxyAllow(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	cfg := &config.Config{
		Server: config.ServerConfig{Upstream: upstream.URL, Mode: "enforce"},
		Limits: config.LimitsConfig{MaxConcurrentTarpitStreams: 64, MaxTarpitBytesPerStream: 4096, MaxTrackedClients: 1000, MaxIssuedCanaries: 1000, ClientTTLSeconds: 60, MaxBodyScanBytes: 4096},
		Tarpit: config.TarpitConfig{Enabled: true, DripIntervalMs: 0, ChunkBytes: 512, LinksPerPage: 8},
	}
	log := telemetry.NewLogger(io.Discard, "", 5, 5)
	cm := canary.NewManager([]byte("bench-secret-32-bytes-minimum!!!"), nil, []string{"/.git/"}, 1000, 4096)
	tp := tarpit.NewHandler(cfg.Tarpit, cfg.Limits, 42, nil)
	h, _ := New(cfg, cm, tp, log)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.1:1234"
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "en-US")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	}
}

func BenchmarkProxyWAFBlock(b *testing.B) {
	cfg := &config.Config{
		Server: config.ServerConfig{Upstream: "http://127.0.0.1:1", Mode: "enforce"},
		Limits: config.LimitsConfig{MaxConcurrentTarpitStreams: 64, MaxTarpitBytesPerStream: 4096, MaxTrackedClients: 1000, MaxIssuedCanaries: 1000, ClientTTLSeconds: 60, MaxBodyScanBytes: 4096},
		Tarpit: config.TarpitConfig{Enabled: true, DripIntervalMs: 0, ChunkBytes: 512, LinksPerPage: 8},
	}
	log := telemetry.NewLogger(io.Discard, "", 5, 5)
	cm := canary.NewManager([]byte("bench-secret-32-bytes-minimum!!!"), nil, nil, 1000, 4096)
	tp := tarpit.NewHandler(cfg.Tarpit, cfg.Limits, 42, nil)
	h, _ := New(cfg, cm, tp, log)

	req := httptest.NewRequest(http.MethodGet, "/search?q=1+union+select+1", nil)
	req.RemoteAddr = "203.0.113.9:1234"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	}
}
