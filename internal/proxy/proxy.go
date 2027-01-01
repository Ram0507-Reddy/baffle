package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"baffle/internal/canary"
	"baffle/internal/challenge"
	"baffle/internal/config"
	"baffle/internal/ratelimit"
	"baffle/internal/store"
	"baffle/internal/tarpit"
	"baffle/internal/telemetry"
	"baffle/internal/waf"
)

type snapshot struct {
	cfg            *config.Config
	rp             *httputil.ReverseProxy
	canaries       *canary.Manager
	tarpit         *tarpit.Handler
	gate           *challenge.Gate
	limiter        *ratelimit.Limiter
	bans           store.BanStore
	log            *telemetry.Logger
	trustedProxies []netip.Prefix
	allowCIDRs     []netip.Prefix
}

type clientState struct {
	trapped    bool
	lastSeen   time.Time
	windowStart time.Time
	hits       int
	paths      map[string]struct{}
}

type Handler struct {
	snap atomic.Pointer[snapshot]

	mu      sync.Mutex
	clients map[string]*clientState
}

func New(cfg *config.Config, cm *canary.Manager, tp *tarpit.Handler, log *telemetry.Logger) (*Handler, error) {
	h := &Handler{
		clients: make(map[string]*clientState),
	}
	if err := h.Reload(cfg, cm, tp, log); err != nil {
		return nil, err
	}
	return h, nil
}

// Reload atomically swaps config, decoys, tarpit, and proxy state with zero dropped requests.
func (h *Handler) Reload(cfg *config.Config, cm *canary.Manager, tp *tarpit.Handler, log *telemetry.Logger) error {
	target, err := url.Parse(cfg.Server.Upstream)
	if err != nil {
		return err
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		// Rewrite Host so SNI/virtual-hosted origins (Firebase, Vercel, Cloudflare) route correctly.
		req.Host = target.Host
	}
	rp.ModifyResponse = func(resp *http.Response) error {
		// Strip leaky server/framework headers so agents cannot fingerprint the origin.
		resp.Header.Del("Server")
		resp.Header.Del("X-Powered-By")
		resp.Header.Del("X-AspNet-Version")
		resp.Header.Del("X-Runtime")
		waf.ApplySecurityHeaders(resp.Header)
		if cfg.Canary.InjectHTMLLink {
			return injectHiddenLink(resp)
		}
		return nil
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, _ error) {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}
	h.snap.Store(&snapshot{
		cfg:            cfg,
		rp:             rp,
		canaries:       cm,
		tarpit:         tp,
		gate:           challenge.NewGate(cfg.HMACSecret(), 3, 2*time.Hour),
		limiter:        ratelimit.New(20, 40, cfg.Limits.MaxTrackedClients),
		bans:           store.NewFileStore("", 3, 24*time.Hour),
		log:            log,
		trustedProxies: config.ParsePrefixes(cfg.Server.TrustedProxies),
		allowCIDRs:     config.ParsePrefixes(cfg.Server.AllowCIDRs),
	})
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := h.snap.Load()
	s.log.RequestsTotal.Add(1)

	// Short-circuit favicon so browsers don't inflate cadence/enumeration scores.
	if r.URL.Path == "/favicon.ico" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Auto-augmented robots.txt so compliant crawlers avoid decoy zones.
	if r.URL.Path == "/robots.txt" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(BuildRobotsTxt("", s.cfg.Canary.PrefixZones)))
		return
	}

	ip := extractClientIP(r, s.trustedProxies)
	bucket := clampSubnet(ip)

	// PoW challenge submission endpoint.
	if r.URL.Path == challenge.PassPath {
		s.gate.HandlePass(w, r, bucket)
		return
	}

	// Anti-lockout allowlist + verified search-bot bypass.
	if isAllowlisted(ip, s.allowCIDRs) || isVerifiedGoodBot(ip) {
		s.rp.ServeHTTP(w, r)
		return
	}

	// Built-in per-subnet token-bucket rate limit.
	if !s.limiter.Allow(bucket, time.Now()) {
		s.log.Emit(telemetry.Event{
			Event:    "rate_limited",
			Mode:     s.cfg.Server.Mode,
			Decision: "rate_limited",
			Score:    80,
			ClientIP: ip,
			Method:   r.Method,
			Path:     r.URL.Path,
		})
		if s.cfg.Server.Mode == "enforce" {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
	}

	// Persistent auto-ban check.
	if s.bans != nil && s.bans.IsBanned(bucket, time.Now().UTC()) {
		if s.cfg.Server.Mode == "enforce" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	// Method & request-size guardrails.
	if !waf.CheckMethod(r.Method) {
		if s.cfg.Server.Mode == "enforce" {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
	}
	if waf.IsBodyTooLarge(r, 10<<20) {
		if s.cfg.Server.Mode == "enforce" {
			http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
			return
		}
	}

	// Inline WAF inspection (SQLi, XSS, path traversal, SSRF, CMDi).
	if ruleID, hit := waf.Inspect(r); hit {
		if s.bans != nil {
			s.bans.RecordViolation(bucket, time.Now().UTC())
		}
		s.log.Emit(telemetry.Event{
			Event:    "waf_hit:" + ruleID,
			Mode:     s.cfg.Server.Mode,
			Decision: "blocked",
			Score:    90,
			ClientIP: ip,
			Method:   r.Method,
			Path:     r.URL.Path,
		})
		if s.cfg.Server.Mode == "enforce" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	// 1. Canary / Decoy Match (highest priority, zero upstream leakage).
	if tmpl, ok := s.canaries.MatchDecoy(r.URL.Path); ok {
		token, err := s.canaries.MintForPath(bucket, r.URL.Path, time.Now().UTC())
		if err != nil {
			s.rp.ServeHTTP(w, r)
			return
		}
		h.markTrapped(bucket, s.cfg.Limits)
		s.log.CanaryHitsTotal.Add(1)
		ct, body := canary.RenderDecoy(tmpl, token)
		s.log.Emit(telemetry.Event{
			Event:     "canary_hit",
			Mode:      s.cfg.Server.Mode,
			Decision:  "trapped",
			Score:     95,
			ClientIP:  ip,
			Method:    r.Method,
			Path:      r.URL.Path,
			CanaryID:  truncateToken(token),
			BytesSent: int64(len(body)),
		})
		sum := sha256.Sum256(body)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		w.Header().Set("Content-Type", ct)
		w.Header().Set("ETag", etag)
		w.Header().Set("Last-Modified", "Tue, 10 Nov 2026 08:15:00 GMT")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}

	// 2. Canary reuse detection (max severity).
	if tok, reused := s.canaries.IsReused(r); reused {
		h.markTrapped(bucket, s.cfg.Limits)
		s.log.CanaryHitsTotal.Add(1)
		s.log.Emit(telemetry.Event{
			Event:    "canary_reuse",
			Mode:     s.cfg.Server.Mode,
			Decision: "trapped",
			Score:    100,
			ClientIP: ip,
			Method:   r.Method,
			Path:     r.URL.Path,
			CanaryID: truncateToken(tok),
		})
		if s.cfg.Server.Mode == "enforce" && s.cfg.Tarpit.Enabled {
			s.tarpit.ServeHTTP(w, r)
			return
		}
	}

	// 3. 7-signal explainable classifier.
	score := h.classify(bucket, r, s.cfg.Limits)
	decision := "allow"
	if score >= 70 {
		decision = "trapped"
	} else if score >= 40 {
		decision = "suspicious"
	}

	// 4. Route Decision.
	if s.cfg.Server.Mode == "enforce" {
		if decision == "trapped" && s.cfg.Tarpit.Enabled {
			s.log.Emit(telemetry.Event{
				Event:    "tarpit_serve",
				Mode:     s.cfg.Server.Mode,
				Decision: decision,
				Score:    score,
				ClientIP: ip,
				Method:   r.Method,
				Path:     r.URL.Path,
			})
			s.tarpit.ServeHTTP(w, r)
			return
		}
		if decision == "suspicious" && !s.gate.HasValidPass(r, bucket) {
			// Register a closed-loop dynamic decoy path for this subnet probe.
			s.canaries.RegisterDecoy("/_internal/probe-"+truncateToken(bucket), "openapi_decoy")
			s.gate.ServeChallenge(w, r)
			return
		}
	}

	s.rp.ServeHTTP(w, r)
}

func (h *Handler) classify(bucket string, r *http.Request, limits config.LimitsConfig) int {
	now := time.Now()
	st := h.touchClient(bucket, r.URL.Path, now, limits)
	if st.trapped {
		return 95
	}

	score := 0
	ua := strings.ToLower(r.UserAgent())
	if ua == "" || strings.Contains(ua, "curl") || strings.Contains(ua, "python-requests") || strings.Contains(ua, "sqlmap") || strings.Contains(ua, "nuclei") || strings.Contains(ua, "httpx") {
		score += 35 // tool_user_agent
	}
	if r.Header.Get("Sec-Fetch-Mode") == "" {
		score += 15 // missing_browser_signals
	}
	if acc := r.Header.Get("Accept"); acc == "" || (!strings.Contains(acc, "text/html") && !strings.Contains(acc, "*/*")) {
		score += 10 // non_browser_accept
	}
	if (strings.Contains(ua, "chrome/") || strings.Contains(ua, "chromium/")) && r.Header.Get("Sec-Ch-Ua") == "" && r.Header.Get("Sec-Fetch-Mode") == "" {
		score += 20 // ua_header_mismatch
	}
	if strings.Contains(ua, "mozilla/") && r.Header.Get("Accept-Language") == "" {
		score += 10 // browser_ua_no_accept_language
	}
	if st.hits > 30 {
		score += 25 // high_cadence (>30 req / 10s)
	}
	if len(st.paths) > 15 {
		score += 20 // enumeration (>15 distinct paths / 10s)
	}
	if score > 100 {
		score = 100
	}
	return score
}

func (h *Handler) touchClient(bucket, path string, now time.Time, limits config.LimitsConfig) clientState {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.clients[bucket]
	if !ok {
		h.evictIfFullLocked(now, limits)
		st = &clientState{windowStart: now, paths: make(map[string]struct{})}
		h.clients[bucket] = st
	}
	if now.Sub(st.windowStart) > 10*time.Second {
		st.windowStart = now
		st.hits = 0
		st.paths = make(map[string]struct{})
	}
	st.lastSeen = now
	st.hits++
	if len(st.paths) < 64 {
		st.paths[path] = struct{}{}
	}
	return *st
}

func (h *Handler) markTrapped(bucket string, limits config.LimitsConfig) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.clients[bucket]
	if !ok {
		h.evictIfFullLocked(now, limits)
		st = &clientState{windowStart: now, paths: make(map[string]struct{})}
		h.clients[bucket] = st
	}
	st.lastSeen = now
	st.trapped = true
}

// evictIfFullLocked uses two-tier eviction: drop expired/untrapped entries first so
// floods cannot flush active trapped clients.
func (h *Handler) evictIfFullLocked(now time.Time, limits config.LimitsConfig) {
	if len(h.clients) < limits.MaxTrackedClients {
		return
	}
	ttl := time.Duration(limits.ClientTTLSeconds) * time.Second
	for k, v := range h.clients {
		if now.Sub(v.lastSeen) > ttl {
			delete(h.clients, k)
		}
	}
	if len(h.clients) < limits.MaxTrackedClients {
		return
	}
	for k, v := range h.clients {
		if !v.trapped {
			delete(h.clients, k)
			if len(h.clients) < limits.MaxTrackedClients {
				return
			}
		}
	}
	for k := range h.clients {
		delete(h.clients, k)
		break
	}
}

func extractClientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !inPrefixes(peer, trusted) {
		return host
	}
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		if _, err := netip.ParseAddr(cf); err == nil {
			return cf
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if _, err := netip.ParseAddr(xri); err == nil {
			return xri
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if addr, err := netip.ParseAddr(cand); err == nil && !inPrefixes(addr, trusted) {
				return cand
			}
		}
	}
	return host
}

// clampSubnet groups IPv4 into /24 and IPv6 into /48 so rotating bots share risk state.
func clampSubnet(ipStr string) string {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return ipStr
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	return netip.PrefixFrom(addr, 48).Masked().String()
}

func isAllowlisted(ipStr string, allow []netip.Prefix) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return inPrefixes(addr.Unmap(), allow)
}

func inPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func injectHiddenLink(resp *http.Response) error {
	ct := resp.Header.Get("Content-Type")
	if !strings.Contains(ct, "text/html") || resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	inject := []byte(canary.HiddenLinkHTML)
	if idx := bytes.LastIndex(bytes.ToLower(body), []byte("</body>")); idx >= 0 {
		updated := make([]byte, 0, len(body)+len(inject))
		updated = append(updated, body[:idx]...)
		updated = append(updated, inject...)
		updated = append(updated, body[idx:]...)
		body = updated
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

func truncateToken(tok string) string {
	if len(tok) > 12 {
		return tok[:12] + "..."
	}
	return tok
}
