package inspect

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/krishnahack13/agentshield/gateway/internal/detect"
	"github.com/krishnahack13/agentshield/gateway/internal/policy"
)

func testStream() *streamState {
	return &streamState{m: Middleware{Detectors: detect.Defaults(), Policy: policy.Default(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
}

func TestInterleavedChoices(t *testing.T) {
	s := testStream()
	for _, step := range []struct {
		i           int
		delta, want string
		final       bool
		err         error
	}{
		{1, "contact a.", "contact ", false, nil},
		{0, "AKIAIOSF", "", false, nil},
		{1, "b@example.com", "[REDACTED:pii.email]", true, nil},
		{0, "ODNN7EXAMPLE ", "", false, errBlocked},
	} {
		got, err := s.push(step.i, step.delta, step.final)
		if got != step.want || err != step.err {
			t.Fatalf("got %q, %v", got, err)
		}
	}
}

func TestCarryLimit(t *testing.T) {
	if got, err := testStream().push(0, strings.Repeat("x", 8193), false); got != "" || err == nil {
		t.Fatal("unchecked token released")
	}
}
