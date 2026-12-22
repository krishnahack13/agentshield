// Package proxy forwards client requests to the upstream LLM provider.
package proxy

import (
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// New returns a reverse proxy that forwards every request to upstream,
// keeping the client's path, query and headers (including Authorization).
func New(upstream *url.URL, timeout time.Duration, logger *slog.Logger) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = upstream.Host
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ResponseHeaderTimeout: timeout,
			IdleConnTimeout:       90 * time.Second,
		},
		// Flush immediately so streamed (SSE) responses reach the client token by token.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("upstream error", "path", r.URL.Path, "err", err)
			http.Error(w, `{"error":{"message":"upstream unavailable","type":"agentshield_error"}}`, http.StatusBadGateway)
		},
	}
	return rp
}
