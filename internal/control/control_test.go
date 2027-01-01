package control

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestControlPlaneAuthAndTenants(t *testing.T) {
	p := NewPlane("super-secret-key")
	h := p.Handler()

	// Unauthenticated request rejected.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/tenants", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}

	// Create tenant.
	body := `{"id":"acme","name":"Acme Corp","upstream":"https://acme.example"}`
	req := httptest.NewRequest(http.MethodPost, "/api/tenants", bytes.NewBufferString(body))
	req.Header.Set("X-API-Key", "super-secret-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}

	// List tenants.
	req = httptest.NewRequest(http.MethodGet, "/api/tenants", nil)
	req.Header.Set("X-API-Key", "super-secret-key")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"id":"acme"`)) {
		t.Fatalf("expected acme tenant in list, got %d %s", rr.Code, rr.Body.String())
	}
}
