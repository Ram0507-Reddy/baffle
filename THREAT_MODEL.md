# Baffle Threat Model

## What Baffle Stops
- Automated HTTP scrapers and scanners (`curl`, `httpx`, `python-requests`, `sqlmap`, `nuclei`).
- Common inline web attacks (`sqli`, `xss`, `path_traversal`, `ssrf`, `cmdi`), disallowed HTTP methods, and oversized request bodies.
- Rapid brute-force / fuzzing bursts via per-subnet token-bucket rate limiting and persistent auto-ban escalation.
- Recon on decoy paths (`/.env`, `/.git/`, `/.aws/`, `/.ssh/`, `/actuator/`, breadcrumb routes) and canary-token reuse across headers, cookies, queries, and bounded `POST`/`PUT`/`PATCH` bodies.
- Origin fingerprinting via leaky headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Runtime`).

## What Baffle Does NOT Stop
- **Human-paced operators in real browsers behind residential proxies:** indistinguishable from legitimate users at the HTTP layer.
- **Authenticated business-logic flaws** (e.g., IDOR/BOLA behind valid user sessions): must be fixed in application code.
- **L3/L4 volumetric DDoS:** requires upstream cloud scrubbing or OS/kernel firewalls (`nftables`/`ufw`).
- **`guard.js` bypasses:** clients that skip JavaScript execution never run `guard.js`.
- **Shared-NAT caution:** `/24` IPv4 and `/48` IPv6 subnet clamping can affect shared campus/carrier NATs in `enforce` mode — use `monitor` mode first and allowlist trusted CIDRs.

## Go Binary vs. Cloudflare Worker Parity

| Feature | Go Binary / Docker | Cloudflare Worker (`edge/worker.js`) | `guard.js` |
| :--- | :---: | :---: | :---: |
| Decoy isolation & `robots.txt` | Yes | Yes | Hidden link only |
| Leaky header stripping | Yes | Yes | No |
| Inline WAF (`sqli`/`xss`/etc.) | Yes | No | No |
| Token-bucket rate limiter | Yes | No | No |
| `FileStore` / `RedisStore` + `/api/blocklist.txt` | Yes | No | No |
| `SIGHUP` hot reload & `ops_listen` | Yes | No | No |
| Post-quantum TLS (`X25519MLKEM768`) | Yes | Managed by CF | N/A |
| 64 KiB body canary scan | Yes | No | No |
