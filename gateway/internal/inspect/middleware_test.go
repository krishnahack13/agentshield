package inspect

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/krishnahack13/agentshield/gateway/internal/detect"
	"github.com/krishnahack13/agentshield/gateway/internal/policy"
)

// run sends body through the middleware and returns the response plus the
// body the upstream handler received ("" if it was never called).
func run(t *testing.T, p policy.Policy, body string) (*httptest.ResponseRecorder, string, string) {
	t.Helper()
	var upstreamGot string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamGot = string(b)
		w.WriteHeader(http.StatusOK)
	})
	var logs bytes.Buffer
	m := Middleware{Detectors: detect.Defaults(), Policy: p, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	m.Wrap(next).ServeHTTP(rec, req)
	return rec, upstreamGot, logs.String()
}

func TestCleanRequestPassesUnchanged(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"hi there"}]}`
	rec, got, logs := run(t, policy.Default(), body)
	if rec.Code != 200 || got != body {
		t.Fatalf("code=%d upstream=%q", rec.Code, got)
	}
	if logs != "" {
		t.Errorf("clean request should not be logged: %s", logs)
	}
}

func TestSecretIsBlocked(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"my key AKIAIOSFODNN7EXAMPLE"}]}`
	rec, got, logs := run(t, policy.Default(), body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403", rec.Code)
	}
	if got != "" {
		t.Fatal("blocked request must not reach upstream")
	}
	if !strings.Contains(rec.Body.String(), "secret.aws_access_key") {
		t.Errorf("response should name the detector: %s", rec.Body)
	}
	if strings.Contains(logs, "AKIAIOSFODNN7EXAMPLE") {
		t.Error("audit log must not contain the secret itself")
	}
}

func TestPIIIsRedacted(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"email me at a.b@example.com please"}]}`
	rec, got, _ := run(t, policy.Default(), body)
	if rec.Code != 200 {
		t.Fatalf("code = %d", rec.Code)
	}
	if strings.Contains(got, "a.b@example.com") || !strings.Contains(got, "[REDACTED:pii.email]") {
		t.Fatalf("upstream got %s", got)
	}
}

func TestOtherRoutesPassThrough(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	m := Middleware{Detectors: detect.Defaults(), Policy: policy.Default(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	rec := httptest.NewRecorder()
	m.Wrap(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	if rec.Code != 204 {
		t.Fatalf("code = %d", rec.Code)
	}
}

func TestBadJSONRejected(t *testing.T) {
	rec, got, _ := run(t, policy.Default(), `{not json`)
	if rec.Code != http.StatusBadRequest || got != "" {
		t.Fatalf("code=%d upstream=%q", rec.Code, got)
	}
}

// runWithUpstream sends body through the middleware to an upstream handler
// and returns the client's response and the audit log.
func runWithUpstream(t *testing.T, body string, upstream http.HandlerFunc) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var logs bytes.Buffer
	m := Middleware{Detectors: detect.Defaults(), Policy: policy.Default(), Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Accept-Encoding", "gzip, br")
	m.Wrap(upstream).ServeHTTP(rec, req)
	return rec, logs.String()
}

func jsonReply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req-1")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

const cleanPrompt = `{"model":"m","messages":[{"role":"user","content":"hi"}]}`

func TestResponsePIIIsRedacted(t *testing.T) {
	reply := `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":"write to a.b@example.com"}}]}`
	rec, logs := runWithUpstream(t, cleanPrompt, jsonReply(200, reply))
	if rec.Code != 200 {
		t.Fatalf("code = %d", rec.Code)
	}
	got := rec.Body.String()
	if strings.Contains(got, "a.b@example.com") || !strings.Contains(got, "[REDACTED:pii.email]") {
		t.Fatalf("client got %s", got)
	}
	if rec.Header().Get("Content-Length") != strconv.Itoa(len(got)) {
		t.Errorf("Content-Length = %s, body is %d bytes", rec.Header().Get("Content-Length"), len(got))
	}
	if rec.Header().Get("X-Request-Id") != "req-1" {
		t.Error("upstream headers should be kept")
	}
	if !strings.Contains(logs, `"stage":"response"`) || strings.Contains(logs, "a.b@example.com") {
		t.Errorf("audit log = %s", logs)
	}
}

func TestResponseSecretIsBlocked(t *testing.T) {
	reply := `{"choices":[{"index":0,"message":{"role":"assistant","content":"use AKIAIOSFODNN7EXAMPLE"}}]}`
	rec, _ := runWithUpstream(t, cleanPrompt, jsonReply(200, reply))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403", rec.Code)
	}
	got := rec.Body.String()
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(got, "response blocked") {
		t.Fatalf("client got %s", got)
	}
	if rec.Header().Get("X-Request-Id") != "" {
		t.Error("headers of a blocked response should not leak through")
	}
}

func TestCleanResponsePassesUnchanged(t *testing.T) {
	reply := `{"choices":[{"index":0,"message":{"role":"assistant","content":"hello"}}],"usage":{"total_tokens":3}}`
	rec, logs := runWithUpstream(t, cleanPrompt, jsonReply(200, reply))
	if rec.Code != 200 || rec.Body.String() != reply || logs != "" {
		t.Fatalf("code=%d body=%s logs=%s", rec.Code, rec.Body, logs)
	}
}

func TestUpstreamErrorPassesThrough(t *testing.T) {
	reply := `{"error":{"message":"rate limited, contact a.b@example.com"}}`
	rec, _ := runWithUpstream(t, cleanPrompt, jsonReply(429, reply))
	if rec.Code != 429 || rec.Body.String() != reply {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}

func TestAcceptEncodingDroppedForInspectedResponses(t *testing.T) {
	var got string
	upstream := func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Accept-Encoding")
		jsonReply(200, `{"choices":[]}`)(w, r)
	}
	if rec, _ := runWithUpstream(t, cleanPrompt, upstream); rec.Code != 200 {
		t.Fatalf("code = %d", rec.Code)
	}
	if got != "" {
		t.Errorf("upstream saw Accept-Encoding %q; compressed bodies cannot be inspected", got)
	}
}

func TestStreamedResponsePassesThrough(t *testing.T) {
	body := `{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	var flushed bool
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {}\n\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
			flushed = true
		}
	}
	rec, _ := runWithUpstream(t, body, upstream)
	if rec.Code != 200 || rec.Body.String() != "data: {}\n\n" || !flushed || !rec.Flushed {
		t.Fatalf("code=%d body=%q flushed=%v", rec.Code, rec.Body, rec.Flushed)
	}
}

func TestOversizedResponseRejected(t *testing.T) {
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(bytes.Repeat([]byte("a"), MaxBodyBytes+1))
	}
	rec, _ := runWithUpstream(t, cleanPrompt, upstream)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502", rec.Code)
	}
}
