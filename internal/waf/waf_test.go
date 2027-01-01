package waf

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInspectDetectsAttackClasses(t *testing.T) {
	cases := []struct {
		target string
		want   string
	}{
		{"/search?q=1+union+select+password+from+users", "sqli"},
		{"/comment?text=<script>alert(1)</script>", "xss"},
		{"/files?path=../../etc/passwd", "path_traversal"},
		{"/fetch?url=http://169.254.169.254/latest/meta-data", "ssrf"},
		{"/ping?host=127.0.0.1;cat+/etc/passwd", "cmdi"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.target, nil)
		got, hit := Inspect(req)
		if !hit || got != tc.want {
			t.Fatalf("Inspect(%q) = (%q, %v), want (%q, true)", tc.target, got, hit, tc.want)
		}
	}

	clean := httptest.NewRequest(http.MethodGet, "/products?page=2&sort=price", nil)
	if id, hit := Inspect(clean); hit {
		t.Fatalf("expected clean request to pass, matched %q", id)
	}
}

func TestCheckMethodAndSecurityHeaders(t *testing.T) {
	if !CheckMethod(http.MethodGet) || !CheckMethod(http.MethodPost) {
		t.Fatalf("expected GET/POST allowed")
	}
	if CheckMethod("TRACE") || CheckMethod("CONNECT") {
		t.Fatalf("expected TRACE/CONNECT disallowed")
	}
	h := http.Header{}
	ApplySecurityHeaders(h)
	if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected baseline security headers to be set")
	}
}
