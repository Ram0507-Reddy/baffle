package tarpit

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"baffle/internal/config"
)

func TestGenerateHTMLAndJSONDeterministic(t *testing.T) {
	a := GenerateHTML(42, "/foo/bar", 10)
	b := GenerateHTML(42, "/foo/bar", 10)
	if !bytes.Equal(a, b) {
		t.Fatalf("expected identical HTML output for same (seed, path)")
	}
	c := GenerateHTML(42, "/foo/baz", 10)
	if bytes.Equal(a, c) {
		t.Fatalf("expected different HTML output for different path")
	}
	if count := strings.Count(string(a), "<a href="); count != 10 {
		t.Fatalf("expected 10 links, got %d", count)
	}

	j1 := GenerateJSON(42, "/api/items.json", 5)
	j2 := GenerateJSON(42, "/api/items.json", 5)
	if !bytes.Equal(j1, j2) {
		t.Fatalf("expected identical JSON output for same (seed, path)")
	}
}

func TestSemaphoreBackpressure(t *testing.T) {
	h := NewHandler(
		config.TarpitConfig{Enabled: true, DripIntervalMs: 0, ChunkBytes: 256, LinksPerPage: 4},
		config.LimitsConfig{MaxConcurrentTarpitStreams: 1, MaxTarpitBytesPerStream: 4096},
		1,
		nil,
	)
	h.sem <- struct{}{}
	defer func() { <-h.sem }()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/maze", nil)
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when saturated, got %d", rr.Code)
	}
}
