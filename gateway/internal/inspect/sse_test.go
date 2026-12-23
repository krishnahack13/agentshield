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
