# Baffle

**Baffle** is a stack-agnostic defensive layer that sits in front of any website or API to detect, challenge, deceive, and slow down automated AI crawlers and autonomous pentesting agents — **without modifying your upstream application**.

Instead of returning `403 Forbidden` (which teaches bots to rotate IPs and retry immediately), Baffle creates **cost asymmetry**:
- **Real browsers** pass straight through with zero friction.
- **Suspicious clients** hit a silent Proof-of-Work challenge.
- **Scanners and canary-tripping agents** are isolated from your origin, fed deterministic decoys, and trapped in a slow-drip Markov maze.

Live site: https://baffle-antiai.web.app

---

## How It Works

Every incoming request flows through an 8-stage pipeline (`internal/proxy/proxy.go`):

```text
Internet
   │
   ▼
Baffle (Go Proxy / Cloudflare Worker)
   ├─ 1. /favicon.ico ──► 204 No Content (prevents inflating browser risk scores)
   ├─ 2. /robots.txt  ──► Auto-augmented with Disallow: for decoy prefix zones
   ├─ 3. /__verify    ──► Validates SHA-256 PoW, sets signed _session_chk cookie
   ├─ 4. Allowlist    ──► allow_cidrs + verified Googlebot/Bingbot bypass all checks
   ├─ 5. Decoy Match  ──► /.env, /.git/, /.aws/, /.ssh/, /actuator/, /_internal/ops-console
   │                      (zero upstream hit, HMAC canary token, ETag + 304 caching)
   ├─ 6. Canary Reuse ──► Checks Bearer/Basic auth, cookies, double-decoded query args,
   │                      and a bounded replayable 64 KiB POST/PUT/PATCH body prefix
   ├─ 7. Risk Scorer  ──► 7 explainable signals (0..100), /24 IPv4 & /48 IPv6 clamping,
   │                      two-tier eviction (drops untrapped entries before trapped ones)
   └─ 8. Route Decision
          ├── monitor mode (default) ──► forward to upstream + log telemetry
          └── enforce mode:
                ├── allow (< 40)      ──► proxy to upstream (strips Server/X-Powered-By)
                ├── suspicious (40..69) ► silent SHA-256 PoW + meta-refresh challenge
                └── trapped (>= 70)   ──► slow-drip Markov HTML / JSON tarpit
```

### Key Design Choices
- **Zero LLM cost in the tarpit:** responses are generated deterministically from `(seed, path)` using an embedded order-2 Markov chain (`internal/tarpit/markov.go`).
- **Stealth & origin hygiene:** strips `Server`, `X-Powered-By`, `X-AspNet-Version`, and `X-Runtime`; decoys return stable per-subnet `ETag` / `Last-Modified` and `304 Not Modified` on `If-None-Match`; neutral cookie/path names (`_session_chk`, `/__verify`).
- **Safe for real traffic:** starts in `mode: "monitor"`, bypasses allowlisted CIDRs and verified search bots, keeps hidden HTML links `aria-hidden="true"` + `tabindex="-1"`, fails open on internal errors, and reloads atomically via `SIGHUP`.
- **Bounded resources:** semaphore-capped concurrent tarpit streams (`503` backpressure when full), capped tracked clients and issued canaries, and an `O(1)` shared FIFO drip queue (`internal/tarpit/fifo.go`).

---

## 3 Ways to Deploy (Platform-Independent)

### 1. One-Line Go Binary (No YAML / No Secret Needed)
```bash
go build -o baffle ./cmd/baffle
./baffle --upstream https://your-app.web.app --listen :8080 --mode monitor
```
*(Or pass `-config baffle.yaml` for full configuration; reload live with `SIGHUP`.)*

### 2. Cloudflare Worker (Free Tier — Firebase / Vercel / Netlify)
```bash
cd edge
# Set UPSTREAM_URL in wrangler.toml
npx wrangler deploy
```

### 3. Drop-In Script (Static Sites / GitHub Pages)
```html
<script src="/guard.js" data-report="/api/telemetry" defer></script>
```
Checks headless browser signals, injects an accessible hidden canary link, and sends `sendBeacon` events.

### 4. Docker Compose (Hardened Non-Root Distroless)
```bash
export BAFFLE_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose up -d --build
```

---

## Repository Layout

- `cmd/baffle/main.go` — CLI entrypoint, `ops_listen` isolation (`/healthz`, `/metrics`), `SIGHUP` reload.
- `internal/config/` — `baffle.yaml` loader, defaults, and CIDR/URL validation.
- `internal/proxy/` — reverse proxy (`Host` rewriting for Firebase/Vercel/Cloudflare), `atomic.Pointer` hot reload, `trusted_proxies` extraction, 7-signal classifier, `ja4h.go`, `bots.go`.
- `internal/waf/` — inline WAF (SQLi, XSS, path traversal, SSRF, CMDi), method/size guardrails, baseline security response headers.
- `internal/ratelimit/` — bounded per-subnet token-bucket rate limiter (`429 Too Many Requests`).
- `internal/store/` — pluggable `BanStore` interface, persistent `FileStore`, stdlib RESP2 `RedisStore`, and `/api/blocklist.txt` export.
- `internal/egress/` — `DialContext` egress/callback firewall blocking loopback, private, link-local, and metadata IP ranges.
- `internal/pq/` — TLS 1.3 hybrid post-quantum key exchange (`X25519MLKEM768`) config helper.
- `internal/canary/` — HMAC-SHA256 canary tokens, stable per-`(subnet, path)` minting, prefix zones, breadcrumb trap, replayable 64 KiB body scan, XML-RPC poisoning & gzip amplification (`poison.go`), MCP/kubeconfig/DNS canaries (`nonhttp.go`).
- `internal/challenge/` — stateless SHA-256 PoW challenge, signed `_session_chk` cookie gate, and CSS-load browser proof (`cssproof.go`).
- `internal/tarpit/` — deterministic HTML/JSON generator, embedded Markov chain (`markov.go`), `O(1)` FIFO drip queue (`fifo.go`).
- `internal/telemetry/` — JSONL logger, SSRF-safe webhooks with throttling + circuit breaker, Slack/Discord/Teams embeds (`webhook.go`), env-configured SMTP email alerts (`email.go`), Fail2Ban formatter (`fail2ban.go`), Prometheus `/metrics`.
- `internal/control/` — API-key-protected multi-tenant control plane foundation (`/api/tenants`).
- `edge/` — Cloudflare Worker (`worker.js`, `wrangler.toml`) and drop-in script (`guard.js`).
- `website/` — static brutalist landing page deployed at `baffle-antiai.web.app`.
- `Dockerfile`, `docker-compose.yml`, `deploy/baffle.service` — container and systemd deployment files.
- `SETUP.md` — step-by-step setup guide covering every deployment method.

---

## Testing

```bash
go test -v ./cmd/... ./internal/...
go build ./cmd/baffle
```

---

## Security Scope

Defensive use only: deploy Baffle only in front of web applications you own or are authorized to protect.

## Docs
- [SETUP.md](SETUP.md) — step-by-step setup for every deployment method
- [ARCHITECTURE.md](ARCHITECTURE.md) — 12-stage request pipeline and module map
- [THREAT_MODEL.md](THREAT_MODEL.md) — what Baffle stops, honest limits, and Go vs. Edge parity
- [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) — ordering, concurrency, and validation checklist
