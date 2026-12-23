package inspect

import (
	"encoding/json"
	"fmt"
)

// ChatResponse is a decoded /v1/chat/completions response.
// Like ChatRequest it keeps unknown fields (id, usage, system_fingerprint,
// per-choice logprobs) so the response can be re-encoded unchanged apart from
// rewritten text.
type ChatResponse struct {
	raw     map[string]json.RawMessage
	Choices []map[string]json.RawMessage
}

// ParseChatResponse decodes a chat completion response body or one JSON stream chunk.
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

// DeltaTexts rewrites streamed choice text by its stable choice index.
// A chunk can contain a subset of choices in any order, so callers must
// key carry-over buffers by index, never by position in the chunk.
func (r *ChatResponse) DeltaTexts(fn func(index int, text string) string) error {
	for i, choice := range r.Choices {
		var delta map[string]json.RawMessage
		if err := json.Unmarshal(choice["delta"], &delta); err != nil || delta == nil {
			return fmt.Errorf("choice %d: invalid delta", i)
		}
		var index *int
		if err := json.Unmarshal(choice["index"], &index); err != nil || index == nil || *index < 0 {
			return fmt.Errorf("choice %d: invalid stream index", i)
		}
		content := delta["content"]
		if len(content) == 0 || string(content) == "null" {
			continue
		}
		var text string
		if err := json.Unmarshal(content, &text); err != nil {
			return fmt.Errorf("choice %d: invalid delta content: %w", i, err)
		}
		if out := fn(*index, text); out != text {
			delta["content"] = mustJSON(out)
			choice["delta"] = mustJSON(delta)
		}
	}
	return nil
}
