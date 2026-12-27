package inspect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/krishnahack13/agentshield/gateway/internal/detect"
	"github.com/krishnahack13/agentshield/gateway/internal/policy"
)

// MaxBodyBytes caps how much of a request body the gateway will read.
const MaxBodyBytes = 10 << 20 // 10 MiB

// Decision is the audit record written for every inspected request or
// response that had findings.
type Decision struct {
	Path     string         `json:"path"`
	Stage    string         `json:"stage"` // "request" or "response"
	Action   policy.Action  `json:"action"`
	Findings []AuditFinding `json:"findings"`
}

// AuditFinding records what was found and where, but never the matched text,
// so the audit log does not become a copy of the sensitive data.
type AuditFinding struct {
	Detector string `json:"detector"`
	Role     string `json:"role"`
	Length   int    `json:"length"`
}

// Middleware inspects chat completion requests before they reach next, and
// responses before they reach the client.
type Middleware struct {
	Detectors []detect.Detector
	Policy    policy.Policy
	Logger    *slog.Logger
	// ObserveDecision receives the action and detector names once per policy evaluation.
	ObserveDecision func(policy.Action, []string)
}

// textVisitor walks the texts of a request or response, as ChatRequest.Texts
// and ChatResponse.Texts do.
type textVisitor func(fn func(role, text string) string) error

// apply runs the detectors over every text, logs the decision and, when the
// policy says redact, rewrites the texts in place. It returns the action and
// the detectors that fired.
func (m Middleware) apply(path, stage string, texts textVisitor) (policy.Action, []string) {
	// First pass: collect findings without changing anything.
	var audit []AuditFinding
	var names []string
	_ = texts(func(role, text string) string {
		for _, f := range detect.ScanAll(text, m.Detectors) {
			audit = append(audit, AuditFinding{Detector: f.Detector, Role: role, Length: f.End - f.Start})
			names = append(names, f.Detector)
		}
		return text
	})

	action := m.Policy.Strictest(names)
	if m.ObserveDecision != nil {
		m.ObserveDecision(action, names)
	}
	if len(audit) > 0 {
		m.Logger.Info("inspection", "decision", Decision{Path: path, Stage: stage, Action: action, Findings: audit})
	}

	if action == policy.Redact {
		// Second pass: redact only the findings whose own action is redact.
		_ = texts(func(_, text string) string {
			var toRedact []detect.Finding
			for _, f := range detect.ScanAll(text, m.Detectors) {
				if m.Policy.ActionFor(f.Detector) == policy.Redact {
					toRedact = append(toRedact, f)
				}
			}
			return detect.Redact(text, toRedact)
		})
	}
	return action, names
}

// Wrap returns a handler that inspects POST /v1/chat/completions bodies and
// passes every other request straight through.
func (m Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			next.ServeHTTP(w, r)
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		req, err := ParseChatRequest(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		switch action, names := m.apply(r.URL.Path, "request", req.Texts); action {
		case policy.Block:
			writeBlocked(w, "request", names)
			return
		case policy.Redact:
			if body, err = req.Encode(); err != nil {
				writeError(w, http.StatusInternalServerError, "could not re-encode request")
				return
			}
		}

		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))

		// Let the proxy's transport negotiate (and undo) compression itself,
		// so the buffered body is plain JSON we can read.
		r.Header.Del("Accept-Encoding")
		m.serveResponse(w, r, next)
	})
}

// inspectResponse applies the policy to a buffered non-streamed response and
// writes the result to w.
func (m Middleware) inspectResponse(w http.ResponseWriter, r *http.Request, buf *bufferedResponse) {
	if buf.overflow {
		writeError(w, http.StatusBadGateway, "upstream response too large to inspect")
		return
	}
	body := buf.body.Bytes()

	// Only successful JSON responses carry model output worth inspecting;
	// upstream errors are passed through as they are.
	inspectable := buf.status/100 == 2 &&
		strings.HasPrefix(buf.header.Get("Content-Type"), "application/json") &&
		(buf.header.Get("Content-Encoding") == "" || buf.header.Get("Content-Encoding") == "identity")
	if inspectable {
		resp, err := ParseChatResponse(body)
		if err != nil {
			m.Logger.Warn("response not inspected", "path", r.URL.Path, "err", err)
		} else {
			switch action, names := m.apply(r.URL.Path, "response", resp.Texts); action {
			case policy.Block:
				writeBlocked(w, "response", names)
				return
			case policy.Redact:
				if body, err = resp.Encode(); err != nil {
					writeError(w, http.StatusInternalServerError, "could not re-encode response")
					return
				}
			}
		}
	}

	for k, v := range buf.header {
		w.Header()[k] = v
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(buf.status)
	_, _ = w.Write(body)
}

// bufferedResponse collects a response from the upstream handler so it can be
// inspected before anything is sent to the client.
type bufferedResponse struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func newBufferedResponse() *bufferedResponse {
	return &bufferedResponse{header: http.Header{}}
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	if b.body.Len()+len(p) > MaxBodyBytes {
		b.overflow = true
		return 0, errResponseTooLarge
	}
	return b.body.Write(p)
}

// Flush is a no-op: nothing is sent until the whole response is inspected.
func (b *bufferedResponse) Flush() {}

var errResponseTooLarge = errors.New("response exceeds inspection limit")

// writeBlocked answers with 403 and the detectors that fired. stage says
// whether the request or the model's response was blocked.
func writeBlocked(w http.ResponseWriter, stage string, detectors []string) {
	uniq := map[string]bool{}
	var list []string
	for _, d := range detectors {
		if !uniq[d] {
			uniq[d] = true
			list = append(list, d)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"type":      "agentshield_blocked",
			"message":   stage + " blocked by AgentShield policy",
			"detectors": list,
		},
	})
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"type": "agentshield_error", "message": msg},
	})
}
