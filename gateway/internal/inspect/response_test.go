package inspect

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestChatResponseTextsAndEncode(t *testing.T) {
	body := `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-4o-mini",
		"choices":[
			{"index":0,"message":{"role":"assistant","content":"the key is abc","refusal":null},"finish_reason":"stop","logprobs":null},
			{"index":1,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"f","arguments":"{}"}}]},"finish_reason":"tool_calls"},
			{"index":2,"message":{"role":"assistant","content":[{"type":"text","text":"part"}]},"finish_reason":"stop"}
		],
		"usage":{"prompt_tokens":5,"completion_tokens":7,"total_tokens":12}}`
	resp, err := ParseChatResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}

	var seen []string
	err = resp.Texts(func(role, text string) string {
		seen = append(seen, role+":"+text)
		return strings.ToUpper(text)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(seen, "|"); got != "assistant:the key is abc|assistant:part" {
		t.Fatalf("seen = %q", got)
	}

	out, err := resp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		ID    string `json:"id"`
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		} `json:"usage"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   json.RawMessage `json:"content"`
				ToolCalls []any           `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ID != "chatcmpl-1" || decoded.Usage.TotalTokens != 12 {
		t.Errorf("other fields lost: %s", out)
	}
	if len(decoded.Choices) != 3 {
		t.Fatalf("choices = %d", len(decoded.Choices))
	}
	if string(decoded.Choices[0].Message.Content) != `"THE KEY IS ABC"` {
		t.Errorf("choice 0 content = %s", decoded.Choices[0].Message.Content)
	}
	if string(decoded.Choices[1].Message.Content) != "null" || len(decoded.Choices[1].Message.ToolCalls) != 1 ||
		decoded.Choices[1].FinishReason != "tool_calls" {
		t.Errorf("tool-call choice changed: %s", out)
	}
	if !strings.Contains(string(decoded.Choices[2].Message.Content), "PART") {
		t.Errorf("choice 2 content = %s", decoded.Choices[2].Message.Content)
	}
}

func TestChatResponseUnchangedKeepsMessageBytes(t *testing.T) {
	body := `{"choices":[{"index":0,"message":{"role":"assistant","content":"hi","x_vendor":{"a":1}}}]}`
	resp, err := ParseChatResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	before := string(resp.Choices[0]["message"])
	if err := resp.Texts(func(_, text string) string { return text }); err != nil {
		t.Fatal(err)
	}
	if after := string(resp.Choices[0]["message"]); after != before {
		t.Errorf("message rewritten without a change: %s -> %s", before, after)
	}
}

func TestParseChatResponseRejectsBadJSON(t *testing.T) {
	for _, body := range []string{`{"choices": `, `{"choices": "nope"}`} {
		if _, err := ParseChatResponse([]byte(body)); err == nil {
			t.Errorf("%s: expected error", body)
		}
	}
}

func TestChatResponseTextsRejectsBadContent(t *testing.T) {
	resp, err := ParseChatResponse([]byte(`{"choices":[{"message":{"role":"assistant","content":42}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Texts(func(_, text string) string { return text }); err == nil {
		t.Fatal("expected error for numeric content")
	}
}

func TestDeltaTexts(t *testing.T) {
	r, err := ParseChatResponse([]byte(`{"id":"a","choices":[
 {"index":4,"delta":{"content":"first","role":"assistant"}},
 {"index":1,"delta":{"content":"second"}},
 {"index":3,"delta":{"content":null,"tool_calls":[]}},
 {"index":2,"delta":{},"finish_reason":"stop"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]string{}
	err = r.DeltaTexts(func(index int, text string) string {
		seen[index] = text
		if index == 4 {
			return "[redacted]"
		}
		return text
	})
	if err != nil || len(seen) != 2 || seen[4] != "first" || seen[1] != "second" {
		t.Fatalf("seen %v, err %v", seen, err)
	}
	b, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"id":"a"`, `"content":"[redacted]"`, `"role":"assistant"`, `"content":"second"`, `"tool_calls":[]`, `"finish_reason":"stop"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
}

func TestDeltaTextsInvalidChoice(t *testing.T) {
	for _, c := range []string{`{"delta":{"content":"a"}}`, `{"index":null,"delta":{}}`, `{"index":-1,"delta":{}}`, `{"index":0,"delta":null}`, `{"index":0,"delta":{"content":42}}`} {
		r, err := ParseChatResponse([]byte(`{"choices":[` + c + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		if r.DeltaTexts(func(int, string) string { t.Fatal("unexpected callback"); return "" }) == nil {
			t.Errorf("accepted %s", c)
		}
	}
}
