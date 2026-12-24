package main

import (
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/krishnahack13/agentshield/gateway/internal/config"
	"github.com/krishnahack13/agentshield/gateway/internal/policy"
)

const chatBody = `{"model":"m","messages":[{"role":"user","content":"hello"}]}`

func testMux(t *testing.T, upstream string) http.Handler {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{ListenAddr: ":0", Upstream: u, UpstreamTimeout: 5 * time.Second}
	return newMux(cfg, policy.Default(), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestHealthz(t *testing.T) {
	h := testMux(t, "http://example.invalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestForwardsPathAndAuthHeader(t *testing.T) {
	var gotPath, gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	gw := httptest.NewServer(testMux(t, upstream.URL))
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(chatBody))
	req.Header.Set("Authorization", "Bearer test-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("upstream path = %q", gotPath)
	}
	if gotAuth != "Bearer test-key" {
		t.Errorf("upstream auth = %q", gotAuth)
	}
}

func TestUpstreamDownReturns502(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	addr := upstream.URL
	upstream.Close() // nothing listens there any more

	rec := httptest.NewRecorder()
	testMux(t, addr).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(chatBody)))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

// An upstream that gzips whenever the client allows it: the gateway must
// still see plain JSON and redact the model's reply end to end.
func TestRedactsGzippedUpstreamResponse(t *testing.T) {
	reply := `{"choices":[{"index":0,"message":{"role":"assistant","content":"mail a.b@example.com"}}]}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte(reply))
			_ = zw.Close()
			return
		}
		_, _ = w.Write([]byte(reply))
	}))
	defer upstream.Close()

	gw := httptest.NewServer(testMux(t, upstream.URL))
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(chatBody))
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("status=%d encoding=%q", resp.StatusCode, resp.Header.Get("Content-Encoding"))
	}
	if strings.Contains(string(body), "a.b@example.com") || !strings.Contains(string(body), "[REDACTED:pii.email]") {
		t.Fatalf("client got %s", body)
	}
}

func TestStreamPolicyThroughProxy(t *testing.T) {
	for _, tc := range []struct{ first, second, want string }{
		{"AKIAIOSF", "ODNN7EXAMPLE", "agentshield_blocked"},
		{"alice@", "example.org", "[REDACTED:pii.email]"},
	} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			for _, piece := range []string{tc.first, tc.second} {
				io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\""+piece+"\"}}]}\n\n")
				w.(http.Flusher).Flush()
			}
			io.WriteString(w, "data: [DONE]\n\n")
		}))
		gw := httptest.NewServer(testMux(t, upstream.URL))
		client := http.Client{Timeout: 5 * time.Second}
		res, err := client.Post(gw.URL+"/v1/chat/completions", "application/json", strings.NewReader("{\"stream\":true,\"messages\":[]}"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		gw.Close()
		upstream.Close()
		if err != nil || strings.Contains(string(b), tc.first) || strings.Contains(string(b), tc.second) || !strings.Contains(string(b), tc.want) {
			t.Fatalf("body %q err %v", b, err)
		}
	}
}
