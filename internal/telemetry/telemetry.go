package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Event struct {
	TS              string `json:"ts"`
	Event           string `json:"event"`
	Mode            string `json:"mode"`
	Decision        string `json:"decision"`
	Score           int    `json:"score"`
	ClientIP        string `json:"client_ip"`
	Method          string `json:"method"`
	Path            string `json:"path"`
	CanaryID        string `json:"canary_id,omitempty"`
	EstTokensBurned int64  `json:"est_tokens_burned,omitempty"`
	BytesSent       int64  `json:"bytes_sent,omitempty"`
}

type Logger struct {
	mu          sync.Mutex
	out         io.Writer
	webhookURL  string
	webhookSafe bool
	emailCfg    EmailConfig
	client      *http.Client

	maxPerMin   int
	maxFailures int
	failures    atomic.Int64
	disabled    atomic.Bool

	throttleMu sync.Mutex
	alertTimes map[string][]time.Time

	RequestsTotal    atomic.Int64
	CanaryHitsTotal  atomic.Int64
	EstTokensBurned  atomic.Int64
	WastedMillis     atomic.Int64
	ActiveTarpitFunc func() int64
}

func NewLogger(out io.Writer, webhookURL string, maxPerMin, maxFailures int) *Logger {
	if maxPerMin <= 0 {
		maxPerMin = 5
	}
	if maxFailures <= 0 {
		maxFailures = 5
	}
	return &Logger{
		out:         out,
		webhookURL:  webhookURL,
		webhookSafe: IsSafeWebhookURL(webhookURL),
		emailCfg:    LoadEmailConfigFromEnv(),
		client:      &http.Client{Timeout: 3 * time.Second},
		maxPerMin:   maxPerMin,
		maxFailures: maxFailures,
		alertTimes:  make(map[string][]time.Time),
	}
}

// IsSafeWebhookURL rejects non-HTTP(S) schemes and loopback/private/link-local targets to mitigate SSRF.
func IsSafeWebhookURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return false
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
			return false
		}
	}
	if u.Hostname() == "localhost" {
		return false
	}
	return true
}

func (l *Logger) Emit(ev Event) {
	if ev.TS == "" {
		ev.TS = time.Now().UTC().Format(time.RFC3339)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}

	l.mu.Lock()
	_, _ = l.out.Write(append(line, '\n'))
	l.mu.Unlock()

	if ev.Event == "canary_hit" || ev.Event == "canary_reuse" || strings.HasPrefix(ev.Event, "waf_hit:") || ev.Event == "rate_limited" {
		if l.allowAlert(ev.ClientIP + "|" + ev.Event) {
			if l.webhookSafe && !l.disabled.Load() {
				if body, err := FormatWebhookPayload(l.webhookURL, ev); err == nil {
					go l.dispatchWebhook(body)
				} else {
					go l.dispatchWebhook(line)
				}
			}
			if l.emailCfg.Enabled() {
				go func(e Event) { _ = SendEmailAlert(l.emailCfg, e) }(ev)
			}
		}
	}
}

func (l *Logger) allowAlert(key string) bool {
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	l.throttleMu.Lock()
	defer l.throttleMu.Unlock()
	kept := l.alertTimes[key][:0]
	for _, t := range l.alertTimes[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.maxPerMin {
		l.alertTimes[key] = kept
		return false
	}
	l.alertTimes[key] = append(kept, now)
	return true
}

func (l *Logger) dispatchWebhook(payload []byte) {
	req, err := http.NewRequest(http.MethodPost, l.webhookURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client.Do(req)
	if err != nil || resp.StatusCode >= 400 {
		if resp != nil {
			_ = resp.Body.Close()
		}
		if l.failures.Add(1) >= int64(l.maxFailures) {
			l.disabled.Store(true)
		}
		return
	}
	l.failures.Store(0)
	_ = resp.Body.Close()
}

func (l *Logger) HealthzHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (l *Logger) MetricsHandler(w http.ResponseWriter, _ *http.Request) {
	var active int64
	if l.ActiveTarpitFunc != nil {
		active = l.ActiveTarpitFunc()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "baffle_requests_total %d\n", l.RequestsTotal.Load())
	fmt.Fprintf(w, "baffle_tarpit_active_streams %d\n", active)
	fmt.Fprintf(w, "baffle_canary_hits_total %d\n", l.CanaryHitsTotal.Load())
	fmt.Fprintf(w, "baffle_est_tokens_burned_total %d\n", l.EstTokensBurned.Load())
	fmt.Fprintf(w, "baffle_tarpit_wasted_seconds_total %.3f\n", float64(l.WastedMillis.Load())/1000.0)
}
