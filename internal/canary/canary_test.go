package canary

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"baffle/internal/config"
)

func TestMintVerifyAndTamper(t *testing.T) {
	m := NewManager([]byte("test-secret-32-bytes-minimum-key!"), []config.DecoyConfig{
		{Path: "/.env", Template: "dotenv"},
	}, []string{"/.git/", "/.aws/"}, 100, 65536)
	now := time.Unix(1700000000, 0).UTC()
	tok, err := m.Mint("203.0.113.0/24", now)
	if err != nil {
		t.Fatalf("Mint failed: %v", err)
	}

	bucket, issued, ok := m.Verify(tok)
	if !ok {
		t.Fatalf("expected valid token")
	}
	if bucket != "203.0.113.0/24" {
		t.Fatalf("got bucket %q, want %q", bucket, "203.0.113.0/24")
	}
	if !issued.Equal(now) {
		t.Fatalf("got issued %v, want %v", issued, now)
	}

	if _, _, ok := m.Verify(tok + "x"); ok {
		t.Fatalf("expected tampered token to fail verification")
	}

	other := NewManager([]byte("different-secret"), nil, nil, 100, 65536)
	if _, _, ok := other.Verify(tok); ok {
		t.Fatalf("expected wrong-secret token to fail verification")
	}
}

func TestIsReusedHeaderAndBody(t *testing.T) {
	m := NewManager([]byte("test-secret-32-bytes-minimum-key!"), nil, nil, 100, 65536)
	tok, err := m.Mint("198.51.100.0/24", time.Now().UTC())
	if err != nil {
		t.Fatalf("Mint failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/profile", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if got, reused := m.IsReused(req); !reused || got != tok {
		t.Fatalf("expected canary reuse detection via Authorization header")
	}

	// Body prefix scan must detect token AND leave body readable for upstream.
	payload := `{"api_key":"` + tok + `"}`
	postReq := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(payload))
	if got, reused := m.IsReused(postReq); !reused || got != tok {
		t.Fatalf("expected canary reuse detection via POST body")
	}
	replayed, _ := io.ReadAll(postReq.Body)
	if string(replayed) != payload {
		t.Fatalf("expected replayed body %q, got %q", payload, string(replayed))
	}

	clean := httptest.NewRequest(http.MethodGet, "/api/profile", nil)
	if _, reused := m.IsReused(clean); reused {
		t.Fatalf("did not expect reuse detection on clean request")
	}
}

func TestMatchDecoyPrefixAndBreadcrumb(t *testing.T) {
	m := NewManager([]byte("secret"), []config.DecoyConfig{
		{Path: "/.env", Template: "dotenv"},
	}, []string{"/.git/", "/.aws/"}, 100, 65536)

	if tmpl, ok := m.MatchDecoy("/.env"); !ok || tmpl != "dotenv" {
		t.Fatalf("expected dotenv decoy match, got %q %v", tmpl, ok)
	}
	if _, ok := m.MatchDecoy("/.aws/credentials"); !ok {
		t.Fatalf("expected prefix zone match for /.aws/credentials")
	}
	if _, ok := m.MatchDecoy(BreadcrumbAdminPath); !ok {
		t.Fatalf("expected breadcrumb admin path match")
	}
	if _, ok := m.MatchDecoy("/index.html"); ok {
		t.Fatalf("did not expect decoy match for /index.html")
	}
}
