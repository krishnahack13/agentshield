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
