package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"baffle/internal/canary"
	"baffle/internal/config"
	"baffle/internal/proxy"
	"baffle/internal/tarpit"
	"baffle/internal/telemetry"
)

func buildRuntime(cfg *config.Config) (*canary.Manager, *tarpit.Handler, *telemetry.Logger) {
	logger := telemetry.NewLogger(os.Stdout, cfg.Alerts.WebhookURL, cfg.Alerts.MaxAlertsPerMinute, cfg.Alerts.MaxWebhookFailures)
	cm := canary.NewManager(cfg.HMACSecret(), cfg.Canary.Decoys, cfg.Canary.PrefixZones, cfg.Limits.MaxIssuedCanaries, cfg.Limits.MaxBodyScanBytes)
	tp := tarpit.NewHandler(cfg.Tarpit, cfg.Limits, 42, func(bytesSent, estTokens int64, wastedSeconds float64) {
		logger.EstTokensBurned.Add(estTokens)
		logger.WastedMillis.Add(int64(wastedSeconds * 1000))
	})
	logger.ActiveTarpitFunc = tp.ActiveStreams
	return cm, tp, logger
}

func main() {
	cfgPath := flag.String("config", "baffle.yaml", "path to baffle.yaml")
	upstreamFlag := flag.String("upstream", "", "override upstream URL (no baffle.yaml required)")
	listenFlag := flag.String("listen", "", "override listen address (e.g. :8080)")
	modeFlag := flag.String("mode", "", "override mode: monitor | enforce")
	flag.Parse()

	var cfg *config.Config
	var err error
	if *upstreamFlag != "" {
		cfg = &config.Config{
			Server: config.ServerConfig{
				Listen:   ":8080",
				Upstream: *upstreamFlag,
				Mode:     "monitor",
			},
			Tarpit: config.TarpitConfig{Enabled: true, DripIntervalMs: 750, ChunkBytes: 512, LinksPerPage: 18},
			Canary: config.CanaryConfig{
				InjectHTMLLink: true,
				Decoys: []config.DecoyConfig{
					{Path: "/.env", Template: "dotenv"},
					{Path: "/.git/HEAD", Template: "git_head"},
					{Path: "/api/internal/swagger.json", Template: "openapi_decoy"},
				},
				PrefixZones: []string{"/.git/", "/.aws/", "/.ssh/", "/actuator/", "/wp-admin/"},
			},
			Limits: config.LimitsConfig{
				MaxConcurrentTarpitStreams: 2048,
				MaxTarpitBytesPerStream:    1048576,
				MaxTrackedClients:          50000,
				MaxIssuedCanaries:          100000,
				ClientTTLSeconds:           3600,
				MaxBodyScanBytes:           65536,
			},
		}
	} else {
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
	}
	if *listenFlag != "" {
		cfg.Server.Listen = *listenFlag
	}
	if *modeFlag != "" {
		cfg.Server.Mode = *modeFlag
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid config: %v", err)
	}
	if len(cfg.HMACSecret()) == 0 {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		_ = os.Setenv(cfg.Canary.HMACSecretEnv, hex.EncodeToString(b))
		log.Printf("generated ephemeral %s (set explicitly for persistent tokens)", cfg.Canary.HMACSecretEnv)
	}

	cm, tp, logger := buildRuntime(cfg)
	ph, err := proxy.New(cfg, cm, tp, logger)
	if err != nil {
		log.Fatalf("init proxy: %v", err)
	}

	opsMux := http.NewServeMux()
	opsMux.HandleFunc("/healthz", logger.HealthzHandler)
	opsMux.HandleFunc("/metrics", logger.MetricsHandler)

	mainMux := http.NewServeMux()
	if cfg.Server.OpsListen == "" {
		mainMux.HandleFunc("/healthz", logger.HealthzHandler)
		mainMux.HandleFunc("/metrics", logger.MetricsHandler)
	} else {
		opsSrv := &http.Server{
			Addr:              cfg.Server.OpsListen,
			Handler:           opsMux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Printf("baffle ops listening on %s", cfg.Server.OpsListen)
			if err := opsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("ops server error: %v", err)
			}
		}()
	}
	mainMux.Handle("/", ph)

	srv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           mainMux,
		ReadHeaderTimeout: time.Duration(cfg.Server.ReadHeaderTimeoutMs) * time.Millisecond,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("baffle listening on %s -> %s (mode=%s)", cfg.Server.Listen, cfg.Server.Upstream, cfg.Server.Mode)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	// SIGHUP reloads baffle.yaml atomically; SIGINT/SIGTERM shuts down cleanly.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-sighup:
			newCfg, err := config.Load(*cfgPath)
			if err != nil {
				log.Printf("reload failed (keeping previous config): %v", err)
				continue
			}
			ncm, ntp, nlog := buildRuntime(newCfg)
			if err := ph.Reload(newCfg, ncm, ntp, nlog); err != nil {
				log.Printf("reload proxy failed: %v", err)
				continue
			}
			log.Printf("reloaded config (mode=%s)", newCfg.Server.Mode)
		case <-stop:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
			return
		}
	}
}
