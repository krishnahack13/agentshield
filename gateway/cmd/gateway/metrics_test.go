package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func requireSamples(t *testing.T, body string, samples ...string) {
	t.Helper()
	for _, sample := range samples {
		if !strings.Contains("\n"+body, "\n"+sample+"\n") {
			t.Errorf("missing %q in %s", sample, body)
		}
	}
}

func TestMetrics(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"one@example.org two@example.org"}}]}`)
	}))
	defer upstream.Close()
	h := testMux(t, upstream.URL)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))
	for _, tc := range []struct {
		text   string
		status int
	}{{"hello", 200}, {"AKIAIOSFODNN7EXAMPLE", 403}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(strings.Replace(chatBody, "hello", tc.text, 1))))
		if rec.Code != tc.status {
			t.Fatalf("status %d, want %d", rec.Code, tc.status)
		}
	}
	for range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
			t.Fatal(rec.Result().Status, rec.Header())
		}
		body := rec.Body.String()
		if strings.Contains(body, "example.org") || strings.Contains(body, "AKIA") {
			t.Fatal("metrics leaked message content")
		}
		requireSamples(t, body, "agentshield_requests_total 2",
			`agentshield_decisions_total{action="allow"} 1`,
			`agentshield_decisions_total{action="redact"} 1`,
			`agentshield_decisions_total{action="block"} 1`,
			`agentshield_findings_total{detector="pii.email"} 2`,
			`agentshield_findings_total{detector="secret.aws_access_key"} 1`,
			"agentshield_request_duration_seconds_count 2")
	}
}

func TestLatencyBuckets(t *testing.T) {
	m := newMetrics()
	m.observeRequest(10 * time.Millisecond)
	m.observeRequest(time.Second)
	m.observeRequest(121 * time.Second)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, nil)
	requireSamples(t, rec.Body.String(),
		`agentshield_request_duration_seconds_bucket{le="0.005"} 0`,
		`agentshield_request_duration_seconds_bucket{le="0.01"} 1`,
		`agentshield_request_duration_seconds_bucket{le="1"} 2`,
		`agentshield_request_duration_seconds_bucket{le="+Inf"} 3`,
		"agentshield_request_duration_seconds_sum 122.01",
		"agentshield_request_duration_seconds_count 3")
}
