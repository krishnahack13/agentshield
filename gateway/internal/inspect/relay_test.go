package inspect

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRelayStopsOnFailure(t *testing.T) {
	for _, tc := range []struct{ input, kind string }{
		{firstDelta + "\n", "agentshield_error"},
		{"data: invalid\n\n", "agentshield_error"},
		{strings.Replace(firstDelta, "hello", "AKIAIOSFODNN7EXAMPLE ", 1) + "\n", "agentshield_blocked"},
	} {
		rec := httptest.NewRecorder()
		err := testStream().relay(rec, strings.NewReader(tc.input))
		body := rec.Body.String()
		if err == nil || !rec.Flushed || !strings.Contains(body, tc.kind) || strings.Contains(body, "AKIA") || strings.Contains(body, "hello") {
			t.Fatalf("%s %v", body, err)
		}
	}
}

func TestRelayStopsAtDone(t *testing.T) {
	rec := httptest.NewRecorder()
	err := testStream().relay(rec, strings.NewReader(firstDelta+"\ndata: [DONE]\n\ndata: invalid\n\n"))
	if err != nil || !strings.HasSuffix(rec.Body.String(), "data: [DONE]\n\n") {
		t.Fatalf("%s %v", rec.Body, err)
	}
}
