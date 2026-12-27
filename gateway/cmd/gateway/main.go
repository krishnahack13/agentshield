// Command gateway runs the AgentShield gateway.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/krishnahack13/agentshield/gateway/internal/config"
	"github.com/krishnahack13/agentshield/gateway/internal/detect"
	"github.com/krishnahack13/agentshield/gateway/internal/inspect"
	"github.com/krishnahack13/agentshield/gateway/internal/policy"
	"github.com/krishnahack13/agentshield/gateway/internal/proxy"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	pol := policy.Default()
	if cfg.PolicyFile != "" {
		if pol, err = policy.Load(cfg.PolicyFile); err != nil {
			logger.Error("invalid policy", "err", err)
			os.Exit(1)
		}
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           newMux(cfg, pol, logger),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("gateway listening", "addr", cfg.ListenAddr, "upstream", cfg.Upstream.String())
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server stopped", "err", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown failed", "err", err)
	}
}

func newMux(cfg config.Config, pol policy.Policy, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	metrics := newMetrics()
	mux.Handle("GET /metrics", metrics)
	inspector := inspect.Middleware{Detectors: detect.Defaults(), Policy: pol, Logger: logger, ObserveDecision: metrics.observeDecision}
	mux.Handle("/", inspector.Wrap(proxy.New(cfg.Upstream, cfg.UpstreamTimeout, logger)))
	return logRequests(mux, logger, metrics)
}

// statusRecorder captures the status code written by the wrapped handler.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Flush keeps streaming working through the logging wrapper.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func logRequests(next http.Handler, logger *slog.Logger, metrics *metrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		elapsed := time.Since(start)
		if r.URL.Path != "/metrics" && r.URL.Path != "/healthz" {
			metrics.observeRequest(elapsed)
		}
		logger.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", elapsed.Milliseconds(),
		)
	})
}
