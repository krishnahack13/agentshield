package inspect

import (
	"strings"
	"testing"
)

const firstDelta = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\n"

func TestFlushTail(t *testing.T) {
	for _, end := range []string{"data: [DONE]\n", "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n"} {
		s := testStream()
		frame, _, err := s.event([]byte(firstDelta))
		if err != nil || strings.Contains(string(frame), "hello") {
			t.Fatal("unexpected early output")
		}
		frame, _, err = s.event([]byte(end))
		if err != nil || strings.Count(string(frame), "hello") != 1 {
			t.Fatalf("%s %v", frame, err)
		}
	}
}

func TestBlockBeforeDone(t *testing.T) {
	s := testStream()
	_, _, err := s.event([]byte(strings.Replace(firstDelta, "hello", "AKIAIOSFODNN7EXAMPLE", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if frame, done, err := s.event([]byte("data: [DONE]\n")); err != errBlocked || done || len(frame) > 0 {
		t.Fatal("unexpected success")
	}
}
