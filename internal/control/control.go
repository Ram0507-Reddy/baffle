package control

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// Tenant represents a hosted customer configuration inside the control plane.
type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Mode      string    `json:"mode"`
	Upstream  string    `json:"upstream"`
	CreatedAt time.Time `json:"created_at"`
}

// Plane provides an API-key-protected multi-tenant SaaS control plane and embedded dashboard.
type Plane struct {
	apiKey string
	mu     sync.RWMutex
	tenants map[string]Tenant
}

func NewPlane(apiKey string) *Plane {
	return &Plane{
		apiKey:  apiKey,
		tenants: make(map[string]Tenant),
	}
}

func (p *Plane) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleDashboard)
	mux.HandleFunc("/api/tenants", p.requireAuth(p.handleTenants))
	return mux
}

func (p *Plane) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p.apiKey == "" {
			http.Error(w, "control plane disabled (no api key)", http.StatusForbidden)
			return
		}
		got := r.Header.Get("X-API-Key")
		if subtle.ConstantTimeCompare([]byte(got), []byte(p.apiKey)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (p *Plane) handleTenants(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p.mu.RLock()
		list := make([]Tenant, 0, len(p.tenants))
		for _, t := range p.tenants {
			list = append(list, t)
		}
		p.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	case http.MethodPost:
		var t Tenant
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&t); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if t.ID == "" || t.Upstream == "" {
			http.Error(w, "id and upstream required", http.StatusBadRequest)
			return
		}
		if t.Mode == "" {
			t.Mode = "monitor"
		}
		t.CreatedAt = time.Now().UTC()
		p.mu.Lock()
		p.tenants[t.ID] = t
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(t)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *Plane) handleDashboard(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html><html><head><meta charset="utf-8"><title>Baffle Control Plane</title></head><body><h1>Baffle Control Plane</h1><p>Use <code>/api/tenants</code> with <code>X-API-Key</code>, <code>/healthz</code>, and <code>/metrics</code>.</p></body></html>`))
}
