# Baffle Security & Concurrency Invariants

## 1. Request-Ordering Invariants
- **Rate limit before WAF** (`internal/ratelimit` → `internal/waf`) keeps CPU cost bounded under abusive floods.
- **Auto-ban before expensive inspection** (`internal/store`) rejects repeat offenders in `< 1 ms` without allocating decoy/tarpit responses.
- **Canary detection before risk scoring** (`internal/canary`) gives high-confidence deception hits immediate priority over heuristics.
- **Allowlist caveat:** `allow_cidrs` and verified search bots bypass scoring/challenges to avoid false positives, but operators should keep `allow_cidrs` narrow — compromised allowlisted IPs bypass enforcement.

## 2. Concurrency & Reload Invariants
- **Atomic snapshot swap (`atomic.Pointer[snapshot]`):** in-flight requests finish on the snapshot they loaded; new requests see the reloaded config. *(Note: existing keep-alive sockets stay open until `IdleTimeout` or graceful shutdown.)*
- **Bounded memory:** `max_tracked_clients`, `max_issued_canaries`, and `max_concurrent_tarpit_streams` cap state growth; two-tier eviction drops untrapped entries before trapped ones.
- **Tarpit saturation:** when the semaphore is full, Baffle returns `503 Service Unavailable` immediately instead of spawning unbounded goroutines.

## 3. Architecture Validation Checklist
1. **HTTP request smuggling:** verify HTTP/1.1 ↔ HTTP/2 framing and conflicting `Content-Length` / `Transfer-Encoding` handling at your ingress proxy.
2. **Cache isolation:** ensure shared CDNs/proxies never cache PoW challenges (`Cache-Control: no-store`) or tarpit pages across users.
3. **Distributed evasion:** validate `/24` IPv4 and `/48` IPv6 clamping against residential-proxy rotation and shared campus/carrier NATs in `monitor` mode first.
4. **PoW replay resistance:** `_session_chk` is HMAC-signed, subnet-bound, `HttpOnly`, `SameSite=Lax`, and `Secure` over TLS.
5. **Upstream failure handling:** verify `Bad Gateway` behavior on upstream timeouts, connection exhaustion, and malformed responses.
6. **Control-plane isolation:** keep `ops_listen` bound to loopback (`127.0.0.1:9090`) and authenticate `/api/tenants` with constant-time `X-API-Key` verification.

## 4. Post-Quantum TLS Caveat
`internal/pq` (`tls.X25519MLKEM768`) protects connections **only where Baffle terminates TLS directly**. If TLS terminates at Nginx, Caddy, or Cloudflare, verify PQ hybrid support at that terminator.
