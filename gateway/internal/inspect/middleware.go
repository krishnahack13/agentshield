package inspect

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/krishnahack13/agentshield/gateway/internal/detect"
	"github.com/krishnahack13/agentshield/gateway/internal/policy"
)

// MaxBodyBytes caps how much of a request body the gateway will read.
const MaxBodyBytes = 10 << 20 // 10 MiB

// Decision is the audit record written for every inspected request.
type Decision struct {
	Path     string         `json:"path"`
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

// Middleware inspects chat completion requests before they reach next.
type Middleware struct {
	Detectors []detect.Detector
	Policy    policy.Policy
	Logger    *slog.Logger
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

		// First pass: collect findings without changing anything.
		var audit []AuditFinding
		var names []string
		_ = req.Texts(func(role, text string) string {
			for _, f := range detect.ScanAll(text, m.Detectors) {
				audit = append(audit, AuditFinding{Detector: f.Detector, Role: role, Length: f.End - f.Start})
				names = append(names, f.Detector)
			}
			return text
		})

		action := m.Policy.Strictest(names)
		if len(audit) > 0 {
			m.Logger.Info("inspection", "decision", Decision{Path: r.URL.Path, Action: action, Findings: audit})
		}

		switch action {
		case policy.Block:
			writeBlocked(w, names)
			return
		case policy.Redact:
			// Second pass: redact only the findings whose own action is redact.
			_ = req.Texts(func(_, text string) string {
				var toRedact []detect.Finding
				for _, f := range detect.ScanAll(text, m.Detectors) {
					if m.Policy.ActionFor(f.Detector) == policy.Redact {
						toRedact = append(toRedact, f)
					}
				}
				return detect.Redact(text, toRedact)
			})
			if body, err = req.Encode(); err != nil {
				writeError(w, http.StatusInternalServerError, "could not re-encode request")
				return
			}
		}

		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		next.ServeHTTP(w, r)
	})
}

func writeBlocked(w http.ResponseWriter, detectors []string) {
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
			"message":   "request blocked by AgentShield policy",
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
