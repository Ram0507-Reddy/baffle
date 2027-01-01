package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"baffle/internal/canary"
	"baffle/internal/config"
	"baffle/internal/tarpit"
	"baffle/internal/telemetry"
)

func newTestProxy(t *testing.T, mode string, allowCIDRs, trusted []string) (*Handler, *int, *canary.Manager) {
	t.Helper()
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>hello upstream</body></html>"))
	}))
	t.Cleanup(upstream.Close)

	cfg := &config.Config{
		Server: config.ServerConfig{
			Upstream:       upstream.URL,
			Mode:           mode,
			AllowCIDRs:     allowCIDRs,
			TrustedProxies: trusted,
		},
		Limits: config.LimitsConfig{
			MaxConcurrentTarpitStreams: 8,
			MaxTarpitBytesPerStream:    4096,
			MaxTrackedClients:          100,
			MaxIssuedCanaries:          100,
			ClientTTLSeconds:           60,
			MaxBodyScanBytes:           4096,
		},
		Canary: config.CanaryConfig{
			InjectHTMLLink: true,
			Decoys:         []config.DecoyConfig{{Path: "/.env", Template: "dotenv"}},
			PrefixZones:    []string{"/.git/", "/.aws/"},
		},
		Tarpit: config.TarpitConfig{Enabled: true, DripIntervalMs: 0, ChunkBytes: 512, LinksPerPage: 4},
	}
	log := telemetry.NewLogger(io.Discard, "", 5, 5)
	cm := canary.NewManager([]byte("secret-key-for-testing-32-bytes!"), cfg.Canary.Decoys, cfg.Canary.PrefixZones, 100, 4096)
	tp := tarpit.NewHandler(cfg.Tarpit, cfg.Limits, 42, nil)
	h, err := New(cfg, cm, tp, log)
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}
	return h, &upstreamHits, cm
}

func TestUpstreamPassThroughAndDecoyIsolation(t *testing.T) {
	h, hits, _ := newTestProxy(t, "enforce", nil, nil)

	// Legitimate browser request passes through to upstream with hidden link injected.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/130.0")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "en-US")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || *hits != 1 {
		t.Fatalf("expected upstream 200 with 1 hit, got code=%d hits=%d", rr.Code, *hits)
	}
	if !strings.Contains(rr.Body.String(), "aria-hidden=\"true\"") {
		t.Fatalf("expected hidden canary link injection in HTML")
	}

	// Decoy path must NOT hit upstream.
	decoyReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
	decoyReq.RemoteAddr = "198.51.100.20:12345"
	decoyRR := httptest.NewRecorder()
	h.ServeHTTP(decoyRR, decoyReq)
	if decoyRR.Code != http.StatusOK || *hits != 1 {
		t.Fatalf("expected zero upstream leakage on decoy, got code=%d hits=%d", decoyRR.Code, *hits)
	}
	if !strings.Contains(decoyRR.Body.String(), "AWS_ACCESS_KEY_ID=AKIA") {
		t.Fatalf("expected format-valid decoy .env content")
	}
}

func TestSuspiciousChallengeAndMonitorParity(t *testing.T) {
	// In enforce mode, curl (missing Sec-Fetch-Mode + tool UA = score 50) gets PoW challenge.
	enf, enfHits, cm := newTestProxy(t, "enforce", nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/pricing", nil)
	req.RemoteAddr = "203.0.113.5:1234"
	req.Header.Set("User-Agent", "curl/8.5.0")
	rr := httptest.NewRecorder()
	enf.ServeHTTP(rr, req)
	if *enfHits != 0 || !strings.Contains(rr.Body.String(), "Checking your browser") {
		t.Fatalf("expected PoW challenge in enforce mode, hits=%d body=%s", *enfHits, rr.Body.String())
	}
	// Closed-loop lure should be registered dynamically.
	if _, ok := cm.MatchDecoy("/_internal/probe-203.0.113.0/..."); !ok {
		t.Fatalf("expected dynamic decoy registered for suspicious subnet")
	}

	// In monitor mode, identical request still reaches upstream.
	mon, monHits, _ := newTestProxy(t, "monitor", nil, nil)
	rr2 := httptest.NewRecorder()
	mon.ServeHTTP(rr2, req)
	if *monHits != 1 {
		t.Fatalf("expected monitor mode to forward to upstream, hits=%d", *monHits)
	}
}

func TestAllowCIDRsRobotsAndTrustedProxy(t *testing.T) {
	h, hits, _ := newTestProxy(t, "enforce", []string{"10.0.0.0/8"}, []string{"192.0.2.1/32"})

	// Allowlisted CIDR bypasses decoy and challenge scoring.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.1.2.3:5000"
	req.Header.Set("User-Agent", "curl/8.5.0")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if *hits != 1 {
		t.Fatalf("expected allowlisted CIDR to bypass challenge, hits=%d", *hits)
	}

	// robots.txt contains Disallow entries for prefix zones.
	robReq := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	robRR := httptest.NewRecorder()
	h.ServeHTTP(robRR, robReq)
	if !strings.Contains(robRR.Body.String(), "Disallow: /.git/") {
		t.Fatalf("expected Disallow: /.git/ in robots.txt, got %q", robRR.Body.String())
	}

	// Trusted proxy extracts client IP from X-Forwarded-For right-to-left.
	tReq := httptest.NewRequest(http.MethodGet, "/", nil)
	tReq.RemoteAddr = "192.0.2.1:9999"
	tReq.Header.Set("X-Forwarded-For", "198.51.100.77, 192.0.2.1")
	if got := extractClientIP(tReq, h.snap.Load().trustedProxies); got != "198.51.100.77" {
		t.Fatalf("expected extracted IP 198.51.100.77, got %q", got)
	}
}
