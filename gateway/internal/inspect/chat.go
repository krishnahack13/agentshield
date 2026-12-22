// Package inspect reads OpenAI-compatible chat payloads, runs detectors on
// the text inside them and rewrites them when a policy asks for redaction.
package inspect

import (
	"encoding/json"
	"fmt"
)

// ChatRequest is a decoded /v1/chat/completions body. Unknown fields are kept
// in raw so the request can be re-encoded without losing anything.
type ChatRequest struct {
	raw      map[string]json.RawMessage
	Messages []map[string]json.RawMessage
}

// ParseChatRequest decodes a chat completion request body.
func ParseChatRequest(body []byte) (*ChatRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode request: %w", err)
	}
	req := &ChatRequest{raw: raw}
	if m, ok := raw["messages"]; ok {
		if err := json.Unmarshal(m, &req.Messages); err != nil {
			return nil, fmt.Errorf("decode messages: %w", err)
		}
	}
	return req, nil
}

// Stream reports whether the client asked for a streamed (SSE) response.
func (r *ChatRequest) Stream() bool {
	var stream bool
	_ = json.Unmarshal(r.raw["stream"], &stream)
	return stream
}

// contentPart is one element of an array-style message content.
type contentPart map[string]json.RawMessage

// Texts calls fn for every piece of text in the messages. fn returns the
// (possibly rewritten) text; returning the input unchanged leaves it as is.
//
// Content may be a plain string or an array of parts like
// {"type":"text","text":"..."}; non-text parts (images, audio) are skipped.
func (r *ChatRequest) Texts(fn func(role, text string) string) error {
	for i, msg := range r.Messages {
		var role string
		_ = json.Unmarshal(msg["role"], &role)

		out, changed, err := rewriteContent(msg["content"], func(text string) string { return fn(role, text) })
		if err != nil {
			return fmt.Errorf("message %d: %w", i, err)
		}
		if changed {
			r.Messages[i]["content"] = out
		}
	}
	return nil
}

// rewriteContent applies fn to the text inside a message content value, which
// may be absent, null, a plain string or an array of typed parts. It returns
// the new content and whether anything changed.
func rewriteContent(content json.RawMessage, fn func(text string) string) (json.RawMessage, bool, error) {
	if len(content) == 0 || string(content) == "null" {
		return content, false, nil
	}

	var s string
	if err := json.Unmarshal(content, &s); err == nil {
		if out := fn(s); out != s {
			return mustJSON(out), true, nil
		}
		return content, false, nil
	}

	var parts []contentPart
	if err := json.Unmarshal(content, &parts); err != nil {
		return nil, false, fmt.Errorf("unsupported content: %w", err)
	}
	changed := false
	for j, p := range parts {
		var typ, text string
		_ = json.Unmarshal(p["type"], &typ)
		if typ != "text" || json.Unmarshal(p["text"], &text) != nil {
			continue
		}
		if out := fn(text); out != text {
			parts[j]["text"] = mustJSON(out)
			changed = true
		}
	}
	if !changed {
		return content, false, nil
	}
	return mustJSON(parts), true, nil
}

// Encode returns the request as JSON with any rewritten messages.
func (r *ChatRequest) Encode() ([]byte, error) {
	if r.Messages != nil {
		r.raw["messages"] = mustJSON(r.Messages)
	}
	return json.Marshal(r.raw)
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only called with values that always encode
	}
	return b
}
