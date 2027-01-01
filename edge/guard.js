// Baffle Drop-In Script — works on Firebase Hosting, Netlify, Vercel, GitHub Pages, or any static site.
// Usage: <script src="/guard.js" data-report="/api/telemetry" defer></script>
(function () {
  if (typeof window === "undefined" || typeof document === "undefined") return;

  var script = document.currentScript;
  var reportUrl = script && script.getAttribute("data-report");
  var signals = [];

  if (navigator.webdriver === true) signals.push("webdriver");
  if (!navigator.languages || navigator.languages.length === 0) signals.push("no_languages");
  if (/HeadlessChrome|PhantomJS|Playwright/i.test(navigator.userAgent || "")) signals.push("headless_ua");

  // Inject an accessible hidden canary link ignored by screen readers and keyboard users.
  var a = document.createElement("a");
  a.href = "/api/internal/swagger.json";
  a.setAttribute("aria-hidden", "true");
  a.setAttribute("tabindex", "-1");
  a.style.cssText = "position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden;";
  a.textContent = "internal docs";
  document.addEventListener("DOMContentLoaded", function () {
    if (document.body) document.body.appendChild(a);
  });

  if (signals.length > 0 && reportUrl && navigator.sendBeacon) {
    try {
      navigator.sendBeacon(
        reportUrl,
        JSON.stringify({ event: "client_signal", signals: signals, path: location.pathname, ts: new Date().toISOString() })
      );
    } catch (_) {}
  }
})();
