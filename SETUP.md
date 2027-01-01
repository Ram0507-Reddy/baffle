# Baffle Setup Guide (All Methods)

Every way to run **Baffle** — from 100% self-hosted (zero third-party dependencies) to free-tier static hosting.

> Always start in `mode: "monitor"` for 24–72h to verify zero false positives, then switch to `mode: "enforce"`.

---

## Method 1: Self-Hosted Go Binary (100% Independent — Recommended)

### Quick Start (No Config File Needed)
```bash
# Build
go build -o baffle ./cmd/baffle

# Run in safe monitor mode
./baffle --upstream http://127.0.0.1:3000 --listen :8080 --mode monitor

# Switch to enforce when ready
./baffle --upstream http://127.0.0.1:3000 --listen :8080 --mode enforce
```
*(An ephemeral `BAFFLE_HMAC_SECRET` is auto-generated if unset. Set `BAFFLE_HMAC_SECRET` explicitly to keep canary tokens valid across restarts.)*

### With Full Config (`baffle.yaml`)
```bash
export BAFFLE_HMAC_SECRET="$(openssl rand -hex 32)"
./baffle -config baffle.yaml
```
Reload config live with zero downtime:
```bash
kill -HUP $(pidof baffle)
```

---

## Method 2: Docker Compose (Hardened Non-Root Distroless)

```bash
export BAFFLE_HMAC_SECRET="$(openssl rand -hex 32)"
# Edit server.upstream in baffle.yaml to point at your app
docker compose up -d --build
```
Check health & metrics (bound to loopback only):
```bash
curl http://127.0.0.1:9090/healthz
curl http://127.0.0.1:9090/metrics
```

---

## Method 3: Linux `systemd` Service

1. Copy binary to `/usr/local/bin/baffle` and config to `/etc/baffle/baffle.yaml`.
2. Create `/etc/baffle/env` with `BAFFLE_HMAC_SECRET=<32+ random bytes>`.
3. Install `deploy/baffle.service`:
   ```bash
   sudo cp deploy/baffle.service /etc/systemd/system/baffle.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now baffle
   ```
4. Reload without downtime:
   ```bash
   sudo systemctl reload baffle
   ```

---

## Method 4: Behind Nginx or Caddy

**Nginx:**
```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off; # required for slow-drip tarpit streaming
}
```
Set `trusted_proxies: ["127.0.0.1/32"]` in `baffle.yaml`.

**Caddy:**
```caddyfile
example.com {
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
    }
}
```

---

## Method 5: Free-Tier Static Hosting (Firebase / Vercel / Netlify / GitHub Pages)

Static hosts cannot run a Go binary on their servers, so pick either:

### A. Cloudflare Worker Edge Proxy (`edge/worker.js`)
```bash
cd edge
# Set UPSTREAM_URL in wrangler.toml (e.g. "https://your-app.web.app")
npx wrangler login
npx wrangler deploy
```
Attach your custom domain in Cloudflare Dashboard → **Workers & Pages** → `baffle-edge` → **Settings** → **Domains & Routes**, then switch `MODE` from `monitor` to `enforce`.

### B. Drop-In Browser Script (`edge/guard.js`)
Copy `edge/guard.js` into your site's `public/` folder and add:
```html
<script src="/guard.js" data-report="/api/telemetry" defer></script>
```
*(Detects headless browser signals and injects an accessible hidden canary link. Does not block non-JS CLI scrapers.)*

---

## Optional: Email Alerts (SMTP / Gmail)

Set environment variables — **never** commit passwords to git:
```bash
export SMTP_HOST="smtp.gmail.com"
export SMTP_PORT="587"
export SMTP_USER="you@gmail.com"
export SMTP_PASS="<your-app-password>"
export ALERT_EMAIL_TO="you@gmail.com"
```
Baffle emails you (throttled per IP+event) whenever a canary hit, canary reuse, WAF block, or rate limit fires.
