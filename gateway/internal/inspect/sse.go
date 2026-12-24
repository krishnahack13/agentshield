package inspect

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

const maxEventBytes = 1 << 20

// splitSSELine accepts LF, CRLF and bare CR, even across network reads.
func splitSSELine(data []byte, eof bool) (int, []byte, error) {
	i := bytes.IndexAny(data, "\r\n")
	if i < 0 {
		if eof && len(data) > 0 {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, nil
	}
	n := i + 1
	if data[i] == '\r' {
		if n == len(data) && !eof {
			return 0, nil, nil
		}
		if n < len(data) && data[n] == '\n' {
			n++
		}
	}
	return n, data[:i], nil
}

// readEvents emits complete events with normalized line endings. Bound
// the entire event as well as each line so repeated fields can't grow forever.
func readEvents(r io.Reader, emit func([]byte) error) error {
	s := bufio.NewScanner(r)
	s.Split(splitSSELine)
	s.Buffer(nil, maxEventBytes+2)
	var event []byte
	first := true
	for s.Scan() {
		line := s.Bytes()
		if first {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
			first = false
		}
		if len(line) == 0 {
			if len(event) > 0 {
				if err := emit(event); err != nil {
					return err
				}
				event = nil
			}
			continue
		}
		if len(event)+len(line)+1 > maxEventBytes {
			return errors.New("SSE event too large")
		}
		event = append(event, line...)
		event = append(event, '\n')
	}
	if err := s.Err(); err != nil {
		return err
	}
	if len(event) > 0 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// rewriteEvent joins SSE data fields before parsing JSON. Keep comments,
// IDs and event types, but never forward the original data after rewriting.
// The returned frame includes its terminating blank line.
func rewriteEvent(event []byte, rewrite func(int, string) string) ([]byte, bool, error) {
	return transformEvent(event, func(c *ChatResponse) error { return c.DeltaTexts(rewrite) })
}

func transformEvent(event []byte, transform func(*ChatResponse) error) (frame []byte, done bool, err error) {
	var fields [][]byte
	var out bytes.Buffer
	for _, line := range bytes.Split(event, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		name, value, _ := bytes.Cut(line, []byte(":"))
		if string(name) == "data" {
			fields = append(fields, bytes.TrimPrefix(value, []byte(" ")))
			continue
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	if len(fields) > 0 {
		data := bytes.Join(fields, []byte("\n"))
		done = string(data) == "[DONE]"
		if !done {
			chunk, err := ParseChatResponse(data)
			if err != nil {
				return nil, false, err
			}
			if chunk.raw == nil {
				return nil, false, errors.New("null chat chunk")
			}
			if err := transform(chunk); err != nil {
				return nil, false, err
			}
			data, err = chunk.Encode()
			if err != nil {
				return nil, false, err
			}
		}
		out.WriteString("data: ")
		out.Write(data)
		out.WriteByte('\n')
	}
	out.WriteByte('\n')
	return out.Bytes(), done, nil
}
