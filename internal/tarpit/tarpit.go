package tarpit

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"baffle/internal/config"
)

var words = []string{
	"gateway", "manifest", "session", "ledger", "cluster", "service", "routing",
	"schema", "archive", "adapter", "endpoint", "replica", "snapshot", "payload",
	"handler", "resolver", "registry", "pipeline", "telemetry", "metadata",
}

type Handler struct {
	cfg     config.TarpitConfig
	maxByte int
	seed    int64
	sem     chan struct{}
	active  atomic.Int64
	onDone  func(bytesSent int64, estTokens int64, wastedSeconds float64)
}

func NewHandler(cfg config.TarpitConfig, limits config.LimitsConfig, seed int64, onDone func(bytesSent, estTokens int64, wastedSeconds float64)) *Handler {
	return &Handler{
		cfg:     cfg,
		maxByte: limits.MaxTarpitBytesPerStream,
		seed:    seed,
		sem:     make(chan struct{}, limits.MaxConcurrentTarpitStreams),
		onDone:  onDone,
	}
}

// ActiveStreams returns the current number of active slow-drip tarpit streams.
func (h *Handler) ActiveStreams() int64 {
	return h.active.Load()
}

// GenerateHTML deterministically builds an HTML maze page from (seed, path).
func GenerateHTML(seed int64, path string, linksPerPage int) []byte {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%s", seed, path)))
	rngSeed := int64(binary.BigEndian.Uint64(h[:8]))
	rng := rand.New(rand.NewSource(rngSeed))

	var buf bytes.Buffer
	buf.WriteString("<!doctype html><html><head><title>Index ")
	fmt.Fprintf(&buf, "%x", h[:4])
	buf.WriteString(`</title><meta name="robots" content="noindex, nofollow"></head><body><h1>Directory Listing</h1><p>`)
	buf.WriteString(defaultChain.Generate(rng, 45))
	buf.WriteString(`</p><ul>`)
	for i := 0; i < linksPerPage; i++ {
		w1 := words[rng.Intn(len(words))]
		w2 := words[rng.Intn(len(words))]
		nextPath := fmt.Sprintf("/%s/%s-%x", w1, w2, rng.Uint32())
		fmt.Fprintf(&buf, `<li><a href="%s">%s %s</a></li>`, nextPath, w1, w2)
	}
	buf.WriteString("</ul></body></html>")
	return buf.Bytes()
}

// GenerateJSON deterministically builds synthetic JSON for API/config probes.
func GenerateJSON(seed int64, path string, items int) []byte {
	h := sha256.Sum256([]byte(fmt.Sprintf("json|%d|%s", seed, path)))
	rngSeed := int64(binary.BigEndian.Uint64(h[:8]))
	rng := rand.New(rand.NewSource(rngSeed))

	var buf bytes.Buffer
	buf.WriteString(`{"status":"ok","items":[`)
	for i := 0; i < items; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"id":"%x","name":"%s-%s","next":"/api/%s/%x.json"}`,
			rng.Uint32(), words[rng.Intn(len(words))], words[rng.Intn(len(words))],
			words[rng.Intn(len(words))], rng.Uint32())
	}
	buf.WriteString(`]}`)
	return buf.Bytes()
}

// ServeHTTP streams a deterministic tarpit response with immediate </head> flush,
// bounded concurrency, and jittered slow-drip chunking.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		http.Error(w, "service busy", http.StatusServiceUnavailable)
		return
	}

	start := time.Now()
	h.active.Add(1)
	defer h.active.Add(-1)

	var body []byte
	contentType := "text/html; charset=utf-8"
	if strings.HasSuffix(r.URL.Path, ".json") {
		contentType = "application/json; charset=utf-8"
		body = GenerateJSON(h.seed, r.URL.Path, h.cfg.LinksPerPage)
	} else {
		body = GenerateHTML(h.seed, r.URL.Path, h.cfg.LinksPerPage)
	}
	if len(body) > h.maxByte {
		body = body[:h.maxByte]
	}

	sum := sha256.Sum256(body)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", `"`+fmt.Sprintf("%x", sum[:8])+`"`)
	w.Header().Set("Last-Modified", "Tue, 10 Nov 2026 08:15:00 GMT")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	baseInterval := time.Duration(h.cfg.DripIntervalMs) * time.Millisecond
	jitterMs := h.cfg.DripJitterMs
	chunkSize := h.cfg.ChunkBytes
	if chunkSize <= 0 {
		chunkSize = 512
	}

	var sent int64
	streamBody := body

	// Flush </head> immediately for HTML so impatient clients enter the trap cleanly.
	if strings.HasPrefix(contentType, "text/html") {
		if idx := bytes.Index(body, []byte("</head>")); idx >= 0 {
			headEnd := idx + len("</head>")
			n, err := w.Write(body[:headEnd])
			sent += int64(n)
			if canFlush {
				flusher.Flush()
			}
			if err != nil {
				h.finish(sent, start)
				return
			}
			streamBody = body[headEnd:]
		}
	}

	for offset := 0; offset < len(streamBody); offset += chunkSize {
		select {
		case <-r.Context().Done():
			h.finish(sent, start)
			return
		default:
		}
		end := offset + chunkSize
		if end > len(streamBody) {
			end = len(streamBody)
		}
		n, err := w.Write(streamBody[offset:end])
		sent += int64(n)
		if canFlush {
			flusher.Flush()
		}
		if err != nil {
			break
		}
		if end < len(streamBody) && baseInterval > 0 {
			wait := baseInterval
			if jitterMs > 0 {
				wait += time.Duration(rand.Intn(jitterMs)) * time.Millisecond
			}
			timer := time.NewTimer(wait)
			select {
			case <-r.Context().Done():
				timer.Stop()
				h.finish(sent, start)
				return
			case <-timer.C:
			}
		}
	}

	h.finish(sent, start)
}

func (h *Handler) finish(sent int64, start time.Time) {
	if h.onDone != nil {
		h.onDone(sent, sent/4, time.Since(start).Seconds())
	}
}
