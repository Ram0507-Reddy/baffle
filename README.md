# Baffle

Stack-agnostic Go reverse proxy (`net/http` + `httputil.ReverseProxy`) that detects, challenges, deceives, and slows automated AI crawlers and autonomous pentesting agents **without modifying the upstream application**.

Only dependency outside the Go standard library: `gopkg.in/yaml.v3`.

## Architecture

Request pipeline in `internal/proxy/proxy.go`:

1. **`/favicon.ico`** → `204 No Content` (prevents browsers from inflating risk scores).
2. **`/robots.txt`** → auto-augmented with `Disallow:` entries for `canary.prefix_zones`.
3. **`/__verify`** → validates stateless SHA-256 PoW submission and issues an HMAC-signed subnet-bound `_session_chk` cookie.
4. **Allowlist & Verified Search Bots** → `server.allow_cidrs` and built-in Googlebot/Bingbot CIDRs (`internal/proxy/bots.go`) bypass all scoring/traps.
5. **Canary / Decoy Match** (zero upstream leakage) → exact decoys (`/.env`, `/.git/HEAD`, `/api/internal/swagger.json`, breadcrumb `/_internal/ops-console`) and longest-prefix `prefix_zones` (`/.git/`, `/.aws/`, `/.ssh/`, `/actuator/`, `/wp-admin/`). Returns format-valid watermarked decoys with deterministic `ETag`, `Last-Modified`, and `If-None-Match` → `304`.
6. **Canary Reuse Detection** → checks `Authorization: Bearer` / `Basic`, cookies, double-decoded query args, and a bounded replayable 64 KiB `POST`/`PUT`/`PATCH` body prefix.
7. **7-Signal Risk Classifier** → scores `0..100` (`tool_user_agent`, `missing_browser_signals`, `non_browser_accept`, `ua_header_mismatch`, `browser_ua_no_accept_language`, `high_cadence`, `enumeration`) using `/24` IPv4 / `/48` IPv6 subnet clamping and two-tier eviction (drops untrapped/expired before trapped).
8. **Route Decision**:
   - `monitor` (default): forwards all non-decoy traffic to upstream while logging telemetry.
   - `enforce`:
     - `allow` (`< 40`): reverse proxy to upstream (strips `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Runtime`; optional hidden `aria-hidden="true"` `tabindex="-1"` HTML canary link).
     - `suspicious` (`40..69`): registers a dynamic decoy probe path and serves the silent SHA-256 PoW + meta-refresh challenge (`internal/challenge`).
     - `trapped` (`>= 70`): streams a deterministic order-2 Markov HTML or JSON tarpit (`internal/tarpit`) with immediate `</head>` flush, jittered slow-drip chunking, `ETag`/`Last-Modified`, and semaphore backpressure (`503` when saturated).

## Module Layout

- `cmd/baffle/main.go` — entrypoint, `ops_listen` isolation (`/healthz`, `/metrics`), `SIGHUP` atomic config reload, graceful shutdown.
- `internal/config/` — `baffle.yaml` loader, defaults, and validation.
- `internal/proxy/` — reverse proxy, `atomic.Pointer[snapshot]` hot reload, `trusted_proxies` IP extraction, classifier, `bots.go`.
- `internal/canary/` — HMAC-SHA256 canary mint/verify (`hmac.Equal`), bounded FIFO token store, prefix zones, breadcrumb, dynamic decoy registration, replayable body scan.
- `internal/challenge/` — stateless PoW challenge and signed `_session_chk` cookie gate.
- `internal/tarpit/` — deterministic HTML/JSON generator, embedded Markov prose (`markov.go`), `O(1)` shared FIFO drip queue (`fifo.go`).
- `internal/telemetry/` — JSONL event logger, SSRF-safe webhooks with throttling + circuit breaker, Slack/Discord/Teams auto-formatting (`webhook.go`), Prometheus `/metrics`.
- `internal/control/` — API-key-protected multi-tenant control plane foundation (`/api/tenants`) and embedded dashboard.
- `Dockerfile`, `docker-compose.yml`, `deploy/baffle.service` — distroless non-root container and hardened systemd unit (`LimitNOFILE=1000000`).

## Quick Start

```powershell
# Run unit & integration tests (excludes cloned repos under "open source/")
go test -v ./cmd/... ./internal/...

# Build binary
go build ./cmd/baffle

# Run in monitor mode (safe default)
$env:BAFFLE_HMAC_SECRET = "change-me-to-32-plus-random-bytes"
.\baffle.exe -config baffle.yaml
```

## Safety & Traffic Guarantees

- Starts in `mode: "monitor"` by default — zero impact on real users until switched to `enforce`.
- Reloadable via `SIGHUP` for zero-downtime rollback to `monitor`.
- Real browsers pass straight through with score `0`; verified search-bot CIDRs and `allow_cidrs` bypass scoring.
- Fail-open on internal canary minting errors.
- `/healthz` and `/metrics` bind to `ops_listen` (`127.0.0.1:9090`), separate from public traffic.
