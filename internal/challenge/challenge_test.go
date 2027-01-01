package challenge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMintAndVerifyPassCookie(t *testing.T) {
	g := NewGate([]byte("test-secret-32-bytes-minimum-key!"), 2, time.Hour)
	c := g.MintPassCookie("203.0.113.0/24", time.Now().UTC(), true)
	if !c.Secure || !c.HttpOnly {
		t.Fatalf("expected Secure and HttpOnly on pass cookie")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(c)
	if !g.HasValidPass(req, "203.0.113.0/24") {
		t.Fatalf("expected valid pass cookie")
	}
	if g.HasValidPass(req, "198.51.100.0/24") {
		t.Fatalf("expected pass cookie to be bound to subnet")
	}
}

func TestVerifyPoWAndHandlePass(t *testing.T) {
	g := NewGate([]byte("test-secret-32-bytes-minimum-key!"), 2, time.Hour)
	chall := "abc123"
	nonce := ""
	for i := 0; i < 100000; i++ {
		cand := fmt.Sprintf("%d", i)
		if g.VerifyPoW(chall, cand) {
			nonce = cand
			break
		}
	}
	if nonce == "" {
		t.Fatalf("failed to find valid PoW nonce")
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, PassPath+"?c="+chall+"&n="+nonce+"&r=/docs", nil)
	g.HandlePass(rr, req, "203.0.113.0/24")
	if rr.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", rr.Code)
	}
	if len(rr.Result().Cookies()) == 0 {
		t.Fatalf("expected bypass cookie to be set")
	}
}
