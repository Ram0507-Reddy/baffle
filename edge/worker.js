// Baffle Edge — 1-file Cloudflare Worker adapter (zero Docker, free tier).
// Put in front of Firebase Hosting, Vercel, Netlify, GitHub Pages, or any URL.
//
// Set UPSTREAM_URL in wrangler.toml (or dashboard env vars).
// Optional: MODE = "monitor" | "enforce" (default "monitor").

const DECOY_PATHS = new Set(["/.env", "/.git/HEAD", "/api/internal/swagger.json", "/_internal/ops-console"]);
const PREFIX_ZONES = ["/.git/", "/.aws/", "/.ssh/", "/actuator/", "/wp-admin/"];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const mode = (env.MODE || "monitor").toLowerCase();
    const upstream = (env.UPSTREAM_URL || "").replace(/\/$/, "");

    if (!upstream) {
      return new Response("Set UPSTREAM_URL env var", { status: 500 });
    }

    // Short-circuit favicon so browsers don't inflate risk scores.
    if (url.pathname === "/favicon.ico") {
      return new Response(null, { status: 204 });
    }

    // Auto-augmented robots.txt for compliant crawlers.
    if (url.pathname === "/robots.txt") {
      const body = "User-agent: *\nAllow: /\n" + PREFIX_ZONES.map((z) => `Disallow: ${z}`).join("\n") + "\n";
      return new Response(body, { headers: { "Content-Type": "text/plain; charset=utf-8" } });
    }

    // Decoy isolation — never hits the origin.
    if (DECOY_PATHS.has(url.pathname) || PREFIX_ZONES.some((p) => url.pathname.startsWith(p))) {
      const token = await randomHex(12);
      const body = url.pathname === "/.env"
        ? `APP_ENV=production\nADMIN_PATH=/_internal/ops-console\nAWS_ACCESS_KEY_ID=AKIA${token.toUpperCase()}\nAPI_KEY=sk-proj-${token}\n`
        : `{"status":"ok","ref":"${token}"}\n`;
      return new Response(body, {
        status: 200,
        headers: {
          "Content-Type": url.pathname.endsWith(".json") ? "application/json" : "text/plain; charset=utf-8",
          "ETag": `"${token.slice(0, 16)}"`,
          "Last-Modified": "Tue, 10 Nov 2026 08:15:00 GMT",
        },
      });
    }

    // Lightweight edge risk scoring.
    const ua = (request.headers.get("User-Agent") || "").toLowerCase();
    let score = 0;
    if (!ua || /curl|python-requests|sqlmap|nuclei|httpx/.test(ua)) score += 35;
    if (!request.headers.get("Sec-Fetch-Mode")) score += 15;
    if (!request.headers.get("Accept-Language") && ua.includes("mozilla/")) score += 10;

    if (mode === "enforce" && score >= 50) {
      return new Response(mazeHTML(url.pathname), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Robots-Tag": "noindex, nofollow",
          "Last-Modified": "Tue, 10 Nov 2026 08:15:00 GMT",
        },
      });
    }

    // Forward to upstream (Firebase Hosting, Vercel, Netlify, etc.) and strip leaky headers.
    const targetURL = upstream + url.pathname + url.search;
    const proxyReq = new Request(targetURL, {
      method: request.method,
      headers: request.headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "follow",
    });
    const resp = await fetch(proxyReq);
    const out = new Response(resp.body, resp);
    out.headers.delete("Server");
    out.headers.delete("X-Powered-By");
    out.headers.delete("X-AspNet-Version");
    out.headers.delete("X-Runtime");
    return out;
  },
};

function mazeHTML(path) {
  const words = ["gateway", "manifest", "session", "cluster", "service", "routing", "schema", "archive"];
  let h = 0;
  for (let i = 0; i < path.length; i++) h = (h * 31 + path.charCodeAt(i)) >>> 0;
  let links = "";
  for (let i = 0; i < 10; i++) {
    h = (h * 1664525 + 1013904223) >>> 0;
    const w1 = words[h % words.length];
    const w2 = words[(h >>> 4) % words.length];
    links += `<li><a href="/${w1}/${w2}-${(h >>> 8).toString(16)}">${w1} ${w2}</a></li>`;
  }
  return `<!doctype html><html><head><title>Index</title><meta name="robots" content="noindex, nofollow"></head><body><h1>Directory Listing</h1><ul>${links}</ul></body></html>`;
}

async function randomHex(bytes) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf).map((b) => b.toString(16).padStart(2, "0")).join("");
}
