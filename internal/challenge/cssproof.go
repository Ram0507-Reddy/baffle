package challenge

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

const CSSProofPath = "/__css/"

// CSSProof tracks pending CSS @import fetches so JS-only PoW solvers without a real
// browser rendering pipeline fail verification (Anubis css-load pattern).
type CSSProof struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	maxSize int
	ttl     time.Duration
}

func NewCSSProof(maxSize int, ttl time.Duration) *CSSProof {
	if maxSize <= 0 {
		maxSize = 50000
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &CSSProof{
		seen:    make(map[string]time.Time),
		maxSize: maxSize,
		ttl:     ttl,
	}
}

func (c *CSSProof) NewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ServeCSS records that the client's renderer actually fetched the stylesheet.
func (c *CSSProof) ServeCSS(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Path[len(CSSProofPath):]
	if id != "" {
		now := time.Now()
		c.mu.Lock()
		if len(c.seen) >= c.maxSize {
			for k, exp := range c.seen {
				if now.After(exp) {
					delete(c.seen, k)
				}
			}
		}
		if len(c.seen) < c.maxSize {
			c.seen[id] = now.Add(c.ttl)
		}
		c.mu.Unlock()
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("/* ok */\n"))
}

// VerifyAndConsume returns true once if id was fetched before expiring.
func (c *CSSProof) VerifyAndConsume(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.seen[id]
	if !ok {
		return false
	}
	delete(c.seen, id)
	return time.Now().Before(exp)
}
