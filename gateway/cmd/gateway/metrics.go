package main

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/krishnahack13/agentshield/gateway/internal/policy"
)

var latencyBounds = [...]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60, 120}

type metrics struct {
	mu        sync.Mutex
	requests  uint64
	seconds   float64
	buckets   [len(latencyBounds)]uint64
	decisions map[policy.Action]uint64
	findings  map[string]uint64
}

func newMetrics() *metrics {
	return &metrics{
		decisions: map[policy.Action]uint64{policy.Allow: 0, policy.Redact: 0, policy.Block: 0},
		findings:  make(map[string]uint64),
	}
}

func (m *metrics) observeRequest(elapsed time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests++
	seconds := elapsed.Seconds()
	m.seconds += seconds
	for i, bound := range latencyBounds {
		if seconds <= bound {
			m.buckets[i]++
		}
	}
}

func (m *metrics) observeDecision(action policy.Action, detectors []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decisions[action]++
	for _, name := range detectors {
		m.findings[name]++
	}
}

func (m *metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	// Snapshot before writing so a slow scrape cannot stall the gateway.
	m.mu.Lock()
	count, sum, buckets := m.requests, m.seconds, m.buckets
	decisions, findings := maps.Clone(m.decisions), maps.Clone(m.findings)
	m.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintln(w, "# TYPE agentshield_requests_total counter")
	fmt.Fprintf(w, "agentshield_requests_total %d\n", count)
	fmt.Fprintln(w, "# TYPE agentshield_decisions_total counter")
	for _, action := range slices.Sorted(maps.Keys(decisions)) {
		fmt.Fprintf(w, "agentshield_decisions_total{action=%q} %d\n", action, decisions[action])
	}
	fmt.Fprintln(w, "# TYPE agentshield_findings_total counter")
	for _, name := range slices.Sorted(maps.Keys(findings)) {
		fmt.Fprintf(w, "agentshield_findings_total{detector=%q} %d\n", name, findings[name])
	}
	fmt.Fprintln(w, "# TYPE agentshield_request_duration_seconds histogram")
	for i, bound := range latencyBounds {
		fmt.Fprintf(w, "agentshield_request_duration_seconds_bucket{le=\"%g\"} %d\n", bound, buckets[i])
	}
	fmt.Fprintf(w, "agentshield_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", count)
	fmt.Fprintf(w, "agentshield_request_duration_seconds_sum %g\n", sum)
	fmt.Fprintf(w, "agentshield_request_duration_seconds_count %d\n", count)
}
