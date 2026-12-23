package inspect

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadEvents(t *testing.T) {
	input := "\ufeff: ping\r\ndata: one\r\ndata: two\r\n\r\n\ndata: three\r\rdata: [DONE]\n\n"
	var got []string
	err := readEvents(iotest.OneByteReader(strings.NewReader(input)), func(b []byte) error { got = append(got, string(b)); return nil })
	if err != nil || strings.Join(got, "|") != ": ping\ndata: one\ndata: two\n|data: three\n|data: [DONE]\n" {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestReadEventsRejectsPartialOrOversizedInput(t *testing.T) {
	for _, input := range []string{"data: partial", "data: partial\n", strings.Repeat("a", maxEventBytes+3) + "\n\n", strings.Repeat(strings.Repeat("b", 1024)+"\n", 1024) + "\n"} {
		if readEvents(strings.NewReader(input), func([]byte) error { t.Fatal("emitted incomplete event"); return nil }) == nil {
			t.Fatal("expected read error")
		}
	}
}

func TestReadEventsStopsOnWriteError(t *testing.T) {
	err := readEvents(strings.NewReader("data: one\n\ndata: two\n\n"), func([]byte) error { return io.ErrClosedPipe })
	if err != io.ErrClosedPipe {
		t.Fatalf("got %v", err)
	}
}

func TestRewriteEvent(t *testing.T) {
	input := ": ping\nid: 7\nevent: message\ndata:{\"choices\":[\ndata: {\"delta\":{\"content\":\"private\"},\"index\":3}]}\n\n"
	err := readEvents(strings.NewReader(input), func(event []byte) error {
		frame, done, err := rewriteEvent(event, func(index int, text string) string {
			if index != 3 || text != "private" {
				t.Fatalf("unexpected delta %d %q", index, text)
			}
			return "[hidden]"
		})
		want := ": ping\nid: 7\nevent: message\ndata: {\"choices\":[{\"delta\":{\"content\":\"[hidden]\"},\"index\":3}]}\n\n"
		if done || string(frame) != want {
			t.Fatalf("got %q, done %t", frame, done)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRewriteEventControlFrames(t *testing.T) {
	for _, event := range []string{": keepalive\n", "data: [DONE]\n", "data: {\"choices\":[],\"usage\":{\"total_tokens\":8}}\n"} {
		frame, done, err := rewriteEvent([]byte(event), nil)
		if err != nil || done != (event == "data: [DONE]\n") || string(frame) != event+"\n" {
			t.Fatalf("%q, done %t, err %v", frame, done, err)
		}
	}
}

func TestRewriteEventRejectsInvalidData(t *testing.T) {
	for _, event := range []string{"data: null\n", "data: {\n", "data: {\"choices\":[{}]}\n", "data: [DONE]\ndata: more\n"} {
		frame, done, err := rewriteEvent([]byte(event), nil)
		if err == nil || done || frame != nil {
			t.Fatalf("invalid frame passed through: %q", frame)
		}
	}
}
