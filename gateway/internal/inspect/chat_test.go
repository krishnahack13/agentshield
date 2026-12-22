package inspect

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTextsStringAndParts(t *testing.T) {
	body := `{"model":"gpt-4o-mini","temperature":0.2,"messages":[
		{"role":"system","content":"be brief"},
		{"role":"user","content":[{"type":"text","text":"hello"},{"type":"image_url","image_url":{"url":"x"}}]},
		{"role":"assistant","content":null,"tool_calls":[]}
	]}`
	req, err := ParseChatRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}

	var seen []string
	err = req.Texts(func(role, text string) string {
		seen = append(seen, role+":"+text)
		return strings.ToUpper(text)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(seen, "|"); got != "system:be brief|user:hello" {
		t.Fatalf("seen = %q", got)
	}

	out, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Model       string  `json:"model"`
		Temperature float64 `json:"temperature"`
		Messages    []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Model != "gpt-4o-mini" || decoded.Temperature != 0.2 {
		t.Errorf("other fields lost: %s", out)
	}
	if !strings.Contains(string(decoded.Messages[0].Content), "BE BRIEF") ||
		!strings.Contains(string(decoded.Messages[1].Content), "HELLO") ||
		!strings.Contains(string(decoded.Messages[1].Content), "image_url") {
		t.Errorf("rewrite not applied correctly: %s", out)
	}
}

func TestParseChatRequestRejectsBadJSON(t *testing.T) {
	if _, err := ParseChatRequest([]byte(`{"messages": "nope"`)); err == nil {
		t.Fatal("expected error")
	}
}
