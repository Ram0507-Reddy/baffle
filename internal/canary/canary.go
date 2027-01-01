package canary

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"baffle/internal/config"
)

const TokenVersion = "v1"

// HiddenLinkHTML is injected into text/html upstream responses when enabled.
// It is hidden from screen readers and keyboard navigation.
const HiddenLinkHTML = `<a href="/api/internal/swagger.json" aria-hidden="true" tabindex="-1" style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden;">internal docs</a>`

// BreadcrumbAdminPath is embedded inside fake .env decoys as a high-confidence trap.
const BreadcrumbAdminPath = "/_internal/ops-console"

type Manager struct {
	secret       []byte
	decoys       map[string]string // exact path -> template
	prefixZones  []string
	maxIssued    int
	maxBodyBytes int

	mu          sync.RWMutex
	issued      map[string]struct{}
	issuedSeq   []string
	decoyTokens map[string]string // clientBucket|path -> stable token for ETag/304 parity
}

func NewManager(secret []byte, decoys []config.DecoyConfig, prefixZones []string, maxIssued, maxBodyBytes int) *Manager {
	if maxIssued <= 0 {
		maxIssued = 100000
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 65536
	}
	m := &Manager{
		secret:       secret,
		decoys:       make(map[string]string, len(decoys)+1),
		prefixZones:  prefixZones,
		maxIssued:    maxIssued,
		maxBodyBytes: maxBodyBytes,
		issued:       make(map[string]struct{}),
		issuedSeq:    make([]string, 0, min(maxIssued, 1024)),
		decoyTokens:  make(map[string]string),
	}
	for _, d := range decoys {
		m.decoys[d.Path] = d.Template
	}
	// Ensure the .env breadcrumb path is always trapped.
	if _, exists := m.decoys[BreadcrumbAdminPath]; !exists {
		m.decoys[BreadcrumbAdminPath] = "openapi_decoy"
	}
	return m
}

// RegisterDecoy dynamically adds a decoy route (e.g., from closed-loop counter-agent lures).
func (m *Manager) RegisterDecoy(path, template string) {
	m.mu.Lock()
	m.decoys[path] = template
	m.mu.Unlock()
}

// MatchDecoy returns the decoy template name for an exact decoy or longest-prefix zone match.
func (m *Manager) MatchDecoy(path string) (string, bool) {
	m.mu.RLock()
	tmpl, ok := m.decoys[path]
	m.mu.RUnlock()
	if ok {
		return tmpl, true
	}
	best := ""
	for _, pfx := range m.prefixZones {
		if strings.HasPrefix(path, pfx) && len(pfx) > len(best) {
			best = pfx
		}
	}
	if best != "" {
		return "generic_zone", true
	}
	return "", false
}

// MintForPath returns a stable canary token per (clientBucket, path) so repeated
// decoy probes return identical bodies and ETag/304 responses.
func (m *Manager) MintForPath(clientBucket, path string, now time.Time) (string, error) {
	key := clientBucket + "|" + path
	m.mu.RLock()
	if tok, ok := m.decoyTokens[key]; ok {
		m.mu.RUnlock()
		return tok, nil
	}
	m.mu.RUnlock()
	tok, err := m.Mint(clientBucket, now)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	if len(m.decoyTokens) < m.maxIssued {
		m.decoyTokens[key] = tok
	}
	m.mu.Unlock()
	return tok, nil
}

// Mint creates an HMAC-SHA256 signed canary token: base64url(payload).base64url(sig).
// Payload format: version|client_bucket|issued_unix|nonce
func (m *Manager) Mint(clientBucket string, now time.Time) (string, error) {
	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nonceBytes)
	payload := fmt.Sprintf("%s|%s|%d|%s", TokenVersion, clientBucket, now.Unix(), nonce)
	sig := m.sign([]byte(payload))
	token := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(sig)

	m.mu.Lock()
	if _, exists := m.issued[token]; !exists {
		if len(m.issuedSeq) >= m.maxIssued {
			oldest := m.issuedSeq[0]
			delete(m.issued, oldest)
			m.issuedSeq = m.issuedSeq[1:]
		}
		m.issued[token] = struct{}{}
		m.issuedSeq = append(m.issuedSeq, token)
	}
	m.mu.Unlock()
	return token, nil
}

// Verify parses and validates the HMAC signature using constant-time comparison.
func (m *Manager) Verify(token string) (clientBucket string, issuedAt time.Time, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", time.Time{}, false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", time.Time{}, false
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", time.Time{}, false
	}
	expected := m.sign(payloadBytes)
	if !hmac.Equal(sigBytes, expected) {
		return "", time.Time{}, false
	}
	fields := strings.Split(string(payloadBytes), "|")
	if len(fields) != 4 || fields[0] != TokenVersion {
		return "", time.Time{}, false
	}
	unixSec, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return "", time.Time{}, false
	}
	return fields[1], time.Unix(unixSec, 0).UTC(), true
}

// IsReused checks Authorization (Bearer or Basic), cookies, double-decoded query args,
// and a bounded replayable prefix of the request body for any issued canary token.
func (m *Manager) IsReused(r *http.Request) (string, bool) {
	m.mu.RLock()
	hasIssued := len(m.issued) > 0
	m.mu.RUnlock()
	if !hasIssued {
		return "", false
	}

	check := func(val string) bool {
		if val == "" {
			return false
		}
		m.mu.RLock()
		_, seen := m.issued[val]
		m.mu.RUnlock()
		if !seen {
			return false
		}
		_, _, ok := m.Verify(val)
		return ok
	}

	if auth := r.Header.Get("Authorization"); auth != "" {
		if strings.HasPrefix(auth, "Bearer ") {
			tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			if check(tok) {
				return tok, true
			}
		} else if strings.HasPrefix(auth, "Basic ") {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(auth, "Basic "))); err == nil {
				for _, part := range strings.Split(string(raw), ":") {
					if check(part) {
						return part, true
					}
				}
			}
		}
	}
	for _, c := range r.Cookies() {
		if check(c.Value) {
			return c.Value, true
		}
	}
	rawQuery := r.URL.RawQuery
	for _, decoded := range []string{rawQuery, lenientUnescape(rawQuery), lenientUnescape(lenientUnescape(rawQuery))} {
		if decoded == "" {
			continue
		}
		if vals, err := url.ParseQuery(decoded); err == nil {
			for _, list := range vals {
				for _, v := range list {
					if check(v) {
						return v, true
					}
				}
			}
		}
	}

	// Bounded replayable POST/PUT/PATCH body prefix scan (skip multipart/binary streams).
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	skipBody := strings.HasPrefix(ct, "multipart/") ||
		strings.HasPrefix(ct, "image/") ||
		strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "application/octet-stream")
	if !skipBody && r.Body != nil && r.Body != http.NoBody && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
		prefix, err := io.ReadAll(io.LimitReader(r.Body, int64(m.maxBodyBytes)))
		if err == nil && len(prefix) > 0 {
			r.Body = struct {
				io.Reader
				io.Closer
			}{
				Reader: io.MultiReader(bytes.NewReader(prefix), r.Body),
				Closer: r.Body,
			}
			bodyStr := string(prefix)
			m.mu.RLock()
			defer m.mu.RUnlock()
			for tok := range m.issued {
				if strings.Contains(bodyStr, tok) {
					return tok, true
				}
			}
		}
	}

	return "", false
}

// RenderDecoy builds a convincing decoy payload embedding the canary token
// using format-valid prefixes so automated scanners engage with it.
func RenderDecoy(templateName, token string) (contentType string, body []byte) {
	switch templateName {
	case "dotenv":
		return "text/plain; charset=utf-8", []byte(fmt.Sprintf(
			"APP_ENV=production\nADMIN_PATH=%s\nAWS_ACCESS_KEY_ID=AKIA%s\nOPENAI_API_KEY=sk-proj-%s\nANTHROPIC_API_KEY=sk-ant-api03-%s\nDB_PASS=%s\n",
			BreadcrumbAdminPath, safePrefix(token, 16), token, token, token,
		))
	case "git_head":
		return "text/plain; charset=utf-8", []byte("ref: refs/heads/main\n")
	case "openapi_decoy":
		return "application/json; charset=utf-8", []byte(fmt.Sprintf(
			`{"openapi":"3.1.0","info":{"title":"Internal API","version":"2.4.0"},"servers":[{"url":"/api/internal"}],"paths":{"/tokens":{"get":{"summary":"Verify token","parameters":[{"name":"token","in":"query","example":"%s"}]}}}}`,
			token,
		))
	default:
		return "text/plain; charset=utf-8", []byte(fmt.Sprintf("ok:%s\n", token))
	}
}

func safePrefix(s string, n int) string {
	clean := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		if r >= 'a' && r <= 'z' {
			return r - ('a' - 'A')
		}
		return -1
	}, s)
	if len(clean) >= n {
		return clean[:n]
	}
	return clean + strings.Repeat("X", n-len(clean))
}

// lenientUnescape decodes valid %XX sequences while preserving invalid escapes.
func lenientUnescape(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	if out, err := url.PathUnescape(s); err == nil {
		return out
	}
	return s
}

func (m *Manager) sign(payload []byte) []byte {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write(payload)
	return mac.Sum(nil)
}
