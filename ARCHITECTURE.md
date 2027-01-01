# Baffle Architecture

## High-Level Request Flow

```text
Internet Client
     │
     ▼
HTTP Server (cmd/baffle/main.go)
     ├─ ops_listen (127.0.0.1:9090): /healthz, /metrics
     └─ public listen (:8080) ──► internal/proxy/proxy.go
           │
           ├─ 1. /favicon.ico ──► 204 No Content
           ├─ 2. /robots.txt  ──► Auto-augmented Disallow: rules
           ├─ 3. /__verify    ──► PoW validation + Secure/HttpOnly _session_chk cookie
           ├─ 4. Allowlist    ──► allow_cidrs + verified Googlebot/Bingbot CIDRs
           │                      (+ VerifyFCrDNS helper in bots.go)
           ├─ 5. Rate Limit   ──► internal/ratelimit (token bucket, 429 + Retry-After)
           ├─ 6. Auto-Ban     ──► internal/store (FileStore / RedisStore, 403)
           ├─ 7. Guardrails   ──► internal/waf (method allowlist, body cap)
           ├─ 8. Inline WAF   ──► SQLi, XSS, path traversal, SSRF, CMDi -> violation + 403
           ├─ 9. Decoy Match  ──► internal/canary (exact + prefix zones + breadcrumb)
           │                      stable per-(subnet, path) HMAC token, ETag + 304
           ├─10. Canary Reuse ──► Bearer/Basic auth, cookies, double-decoded query,
           │                      64 KiB replayable body scan (skips multipart/binary)
           ├─11. Risk Scorer  ──► 7 signals + JA4H helper, /24 & /48 clamping,
           │                      two-tier eviction (untrapped before trapped)
           └─12. Route Decision
                  ├── monitor (default) ──► forward to upstream + log telemetry
                  └── enforce:
                        ├── allow (< 40)       ──► ReverseProxy (Host rewrite, strip leaky headers,
                        │                          apply CSP/HSTS/X-Frame-Options/nosniff)
                        ├── suspicious (40..69) ─► PoW challenge + dynamic decoy lure
                        └── trapped (>= 70)    ──► internal/tarpit (Markov HTML/JSON,
                                                   </head> flush, semaphore cap, FIFO DripQueue)
```

## Module Map

| Package | Responsibility |
| :--- | :--- |
| `cmd/baffle` | CLI flags (`--upstream`, `--listen`, `--mode`, `-config`), ephemeral secret generation, `ops_listen` isolation, `SIGHUP` atomic reload, graceful shutdown. |
| `internal/config` | YAML config loader (`baffle.yaml`), defaults, CIDR/URL validation. |
| `internal/proxy` | `atomic.Pointer[snapshot]` reverse proxy, `Host` rewriting, `trusted_proxies` extraction, 7-signal classifier, `bots.go` (`VerifyFCrDNS`), `ja4h.go`, `bench_test.go`. |
| `internal/waf` | Inline WAF rules (`sqli`, `xss`, `path_traversal`, `ssrf`, `cmdi`), method/body guardrails, security response headers. |
| `internal/ratelimit` | Bounded per-subnet token-bucket rate limiter. |
| `internal/store` | `BanStore` interface, persistent `FileStore`, stdlib RESP2 `RedisStore`, `/api/blocklist.txt` handler. |
| `internal/canary` | HMAC-SHA256 canary tokens, `MintForPath` stability, prefix zones, breadcrumb trap, replayable 64 KiB body scan, `poison.go` (XML-RPC + gzip amp), `nonhttp.go` (MCP/kubeconfig/DNS). |
| `internal/challenge` | Stateless SHA-256 PoW gate (`_session_chk`, `/__verify`), `cssproof.go` (`/__css/` rendering proof). |
| `internal/tarpit` | Deterministic order-2 Markov HTML/JSON generator (`markov.go`), `</head>` flush, jittered slow-drip, `O(1)` shared `DripQueue` (`fifo.go`). |
| `internal/egress` | `DialContext` SSRF/callback firewall blocking private/loopback/link-local/metadata IPs. |
| `internal/pq` | TLS 1.3 hybrid post-quantum config (`tls.X25519MLKEM768`). |
| `internal/telemetry` | JSONL logger, SSRF-safe webhooks, throttling, circuit breaker, Slack/Discord/Teams embeds (`webhook.go`), env-configured SMTP email (`email.go`), Fail2Ban formatter (`fail2ban.go`), Prometheus `/metrics`. |
| `internal/control` | API-key-protected multi-tenant control plane (`/api/tenants`). |
| `edge/` | Cloudflare Worker (`worker.js`, `wrangler.toml`) and static drop-in (`guard.js`). |
| `website/` | Static brutalist landing page deployed at `https://baffle-antiai.web.app`. |

## Concurrency & Safety Invariants
- **Lock-free reload:** `atomic.Pointer[snapshot]` swaps config/proxy/rules on `SIGHUP` with zero dropped connections.
- **Fail-open:** internal minting errors forward legitimate requests to upstream.
- **Bounded resources:** semaphore-capped tarpit streams (`503` when saturated), capped client/canary maps, and `O(1)` shared FIFO drip queue.
- **Zero external deps:** Go standard library + `gopkg.in/yaml.v3`.
