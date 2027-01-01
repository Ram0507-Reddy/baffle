package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"baffle/internal/canary"
	"baffle/internal/config"
	"baffle/internal/tarpit"
	"baffle/internal/telemetry"
)

func TestIPv6SubnetClamping(t *testing.T) {
	a := clampSubnet("2001:db8:abcd:1::1")
	b := clampSubnet("2001:db8:abcd:9::f")
	if a != b {
		t.Fatalf("expected same /48 bucket for rotating IPv6, got %q vs %q", a, b)
	}
	v4a := clampSubnet("203.0.113.10")
	v4b := clampSubnet("203.0.113.200")
	if v4a != v4b {
		t.Fatalf("expected same /24 bucket for IPv4, got %q vs %q", v4a, v4b)
	}
}

func TestUpstreamFailureReturnsGeneric502(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Upstream: deadURL, Mode: "enforce"},
		Limits: config.LimitsConfig{MaxConcurrentTarpitStreams: 4, MaxTarpitBytesPerStream: 4096, MaxTrackedClients: 100, MaxIssuedCanaries: 100, ClientTTLSeconds: 60, MaxBodyScanBytes: 4096},
		Tarpit: config.TarpitConfig{Enabled: true, DripIntervalMs: 0, ChunkBytes: 512, LinksPerPage: 4},
	}
	log := telemetry.NewLogger(io.Discard, "", 5, 5)
	cm := canary.NewManager([]byte("secret-key-for-testing-32-bytes!"), nil, nil, 100, 4096)
	tp := tarpit.NewHandler(cfg.Tarpit, cfg.Limits, 42, nil)
	h, err := New(cfg, cm, tp, log)
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "en-US")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d", rr.Code)
	}
	if strings.Contains(strings.ToLower(rr.Body.String()), "connection refused") {
		t.Fatalf("unexpected internal error leak in 502 body: %q", rr.Body.String())
	}
}

func TestChallengeSetsNoStoreCacheHeader(t *testing.T) {
	h, _, _ := newTestProxy(t, "enforce", nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/docs", nil)
	req.RemoteAddr = "203.0.113.44:1234"
	req.Header.Set("User-Agent", "curl/8.5.0")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on PoW challenge, got %q", rr.Header().Get("Cache-Control"))
	}
}

func TestConflictingContentLengthAndTERejected(t *testing.T) {
	var seenCL int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCL = r.ContentLength
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	// Conflicting Transfer-Encoding and Content-Length (classic CL.TE probe).
	// Per RFC 9112, Go's net/http must strip Content-Length and use chunked framing (-1).
	_, _ = conn.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response failed: %v", err)
	}
	_ = resp.Body.Close()
	if seenCL != -1 {
		t.Fatalf("expected conflicting Content-Length to be stripped (-1), got %d", seenCL)
	}
}

func TestTwoTierEvictionProtectsTrappedSubnets(t *testing.T) {
	h, _, _ := newTestProxy(t, "enforce", nil, nil)
	limits := config.LimitsConfig{MaxTrackedClients: 3, ClientTTLSeconds: 3600}

	h.markTrapped("198.51.100.0/24", limits)
	// Flood with untrapped noise beyond MaxTrackedClients.
	for _, b := range []string{"203.0.113.0/24", "192.0.2.0/24", "10.0.1.0/24", "10.0.2.0/24"} {
		h.classify(b, httptest.NewRequest(http.MethodGet, "/", nil), limits)
	}

	h.mu.Lock()
	st, ok := h.clients["198.51.100.0/24"]
	h.mu.Unlock()
	if !ok || !st.trapped {
		t.Fatalf("expected trapped subnet 198.51.100.0/24 to survive two-tier eviction")
	}
}
