package inspect

import (
	"encoding/json"
	"fmt"
)

// ChatResponse is a decoded non-streamed /v1/chat/completions response.
// Like ChatRequest it keeps unknown fields (id, usage, system_fingerprint,
// per-choice logprobs) so the response can be re-encoded unchanged apart from
// rewritten text.
type ChatResponse struct {
	raw     map[string]json.RawMessage
	Choices []map[string]json.RawMessage
}

// ParseChatResponse decodes a chat completion response body.
func ParseChatResponse(body []byte) (*ChatResponse, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	resp := &ChatResponse{raw: raw}
	if c, ok := raw["choices"]; ok {
		if err := json.Unmarshal(c, &resp.Choices); err != nil {
			return nil, fmt.Errorf("decode choices: %w", err)
		}
	}
	return resp, nil
}

// Texts calls fn for the text of every choice's message, the same way
// ChatRequest.Texts does for request messages. The role passed to fn is the
// message's role, normally "assistant". Choices without a message or with
// null content (for example pure tool calls) are skipped.
func (r *ChatResponse) Texts(fn func(role, text string) string) error {
	for i, choice := range r.Choices {
		rawMsg, ok := choice["message"]
		if !ok || string(rawMsg) == "null" {
			continue
		}
		var msg map[string]json.RawMessage
		if err := json.Unmarshal(rawMsg, &msg); err != nil {
			return fmt.Errorf("choice %d: decode message: %w", i, err)
		}
		var role string
		_ = json.Unmarshal(msg["role"], &role)

		out, changed, err := rewriteContent(msg["content"], func(text string) string { return fn(role, text) })
		if err != nil {
			return fmt.Errorf("choice %d: %w", i, err)
		}
		if changed {
			msg["content"] = out
			r.Choices[i]["message"] = mustJSON(msg)
		}
	}
	return nil
}

// Encode returns the response as JSON with any rewritten choices.
func (r *ChatResponse) Encode() ([]byte, error) {
	if r.Choices != nil {
		r.raw["choices"] = mustJSON(r.Choices)
	}
	return json.Marshal(r.raw)
}
