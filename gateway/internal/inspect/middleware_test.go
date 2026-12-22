package inspect

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
