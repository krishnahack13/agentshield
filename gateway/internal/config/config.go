// Package config loads gateway settings from environment variables.
package config

import (
	"fmt"
	"net/url"
	"os"
	"time"
)

// Config holds the runtime settings of the gateway.
type Config struct {
	// ListenAddr is the address the gateway listens on, e.g. ":8080".
	ListenAddr string
	// Upstream is the OpenAI-compatible provider requests are forwarded to.
	Upstream *url.URL
	// UpstreamTimeout bounds a single call to the provider.
	UpstreamTimeout time.Duration
	// PolicyFile is an optional JSON policy; empty means the built-in default.
	PolicyFile string
}

// Load reads the configuration from the environment and validates it.
func Load() (Config, error) {
	cfg := Config{
		ListenAddr:      getenv("LISTEN_ADDR", ":8080"),
		UpstreamTimeout: 120 * time.Second,
		PolicyFile:      os.Getenv("POLICY_FILE"),
	}

	raw := os.Getenv("UPSTREAM_URL")
	if raw == "" {
		return Config{}, fmt.Errorf("UPSTREAM_URL is required (e.g. https://api.openai.com)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return Config{}, fmt.Errorf("UPSTREAM_URL %q is not a valid absolute URL", raw)
	}
	cfg.Upstream = u

	if v := os.Getenv("UPSTREAM_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("UPSTREAM_TIMEOUT %q: %w", v, err)
		}
		cfg.UpstreamTimeout = d
	}
	return cfg, nil
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
