package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	CookieName = "_session_chk"
	PassPath   = "/__verify"
)

// Gate issues and validates stateless HMAC-signed SHA-256 Proof-of-Work challenges
// and bypass cookies for suspicious (score 40..69) traffic.
type Gate struct {
	secret     []byte
	difficulty int // leading hex '0' characters required
	ttl        time.Duration
}

func NewGate(secret []byte, difficulty int, ttl time.Duration) *Gate {
	if difficulty <= 0 {
		difficulty = 3
	}
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	return &Gate{
		secret:     secret,
		difficulty: difficulty,
		ttl:        ttl,
	}
}

// HasValidPass checks for a valid, unexpired, HMAC-signed bypass cookie bound to clientBucket.
func (g *Gate) HasValidPass(r *http.Request, clientBucket string) bool {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		return false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	if !hmac.Equal(sig, g.sign(payloadBytes)) {
		return false
	}
	fields := strings.Split(string(payloadBytes), "|")
	if len(fields) != 3 || fields[0] != clientBucket {
		return false
	}
	exp, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	return true
}

// VerifyPoW checks SHA-256(challenge + ":" + nonce) has at least difficulty leading hex zeros.
func (g *Gate) VerifyPoW(challenge, nonce string) bool {
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	hexSum := hex.EncodeToString(sum[:])
	prefix := strings.Repeat("0", g.difficulty)
	return strings.HasPrefix(hexSum, prefix)
}

// MintPassCookie returns a signed bypass cookie bound to clientBucket.
func (g *Gate) MintPassCookie(clientBucket string, now time.Time, secure bool) *http.Cookie {
	nonce := make([]byte, 6)
	_, _ = rand.Read(nonce)
	exp := now.Add(g.ttl).Unix()
	payload := fmt.Sprintf("%s|%d|%s", clientBucket, exp, hex.EncodeToString(nonce))
	val := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(g.sign([]byte(payload)))
	return &http.Cookie{
		Name:     CookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(g.ttl.Seconds()),
	}
}

// ServeChallenge renders a lightweight SHA-256 PoW HTML interstitial with a meta-refresh fallback.
func (g *Gate) ServeChallenge(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	chall := hex.EncodeToString(b)
	redir := r.URL.RequestURI()
	if !strings.HasPrefix(redir, "/") || strings.HasPrefix(redir, "//") {
		redir = "/"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "User-Agent, Cookie")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Checking your browser...</title><meta http-equiv="refresh" content="8;url=%s"></head><body><p>Verifying request...</p><script>
(async()=>{const c=%q,d=%d,p="0".repeat(d),e=new TextEncoder();
for(let n=0;;n++){const h=await crypto.subtle.digest("SHA-256",e.encode(c+":"+n));
const s=Array.from(new Uint8Array(h)).map(x=>x.toString(16).padStart(2,"0")).join("");
if(s.startsWith(p)){location.replace(%q+"?c="+encodeURIComponent(c)+"&n="+n+"&r="+encodeURIComponent(%q));return;}}
})();
</script></body></html>`, redir, chall, g.difficulty, PassPath, redir)
}

// HandlePass validates the PoW submission, sets the signed bypass cookie, and redirects.
func (g *Gate) HandlePass(w http.ResponseWriter, r *http.Request, clientBucket string) {
	chall := r.URL.Query().Get("c")
	nonce := r.URL.Query().Get("n")
	redir := r.URL.Query().Get("r")
	if !strings.HasPrefix(redir, "/") || strings.HasPrefix(redir, "//") {
		redir = "/"
	}
	if chall == "" || nonce == "" || !g.VerifyPoW(chall, nonce) {
		http.Error(w, "invalid challenge", http.StatusForbidden)
		return
	}
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, g.MintPassCookie(clientBucket, time.Now().UTC(), secure))
	http.Redirect(w, r, redir, http.StatusFound)
}

func (g *Gate) sign(payload []byte) []byte {
	mac := hmac.New(sha256.New, g.secret)
	mac.Write(payload)
	return mac.Sum(nil)
}
