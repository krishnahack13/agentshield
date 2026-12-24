package inspect

import (
	"errors"
	"io"
	"net/http"
)

var errDone = errors.New("end of chat stream")

// relay runs after the HTTP headers have been sent. Signal failures in
// the SSE protocol, without including upstream text or parser errors.
func (s *streamState) relay(w http.ResponseWriter, r io.Reader) error {
	send := func(frame []byte) error {
		if _, err := w.Write(frame); err != nil {
			return err
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		return nil
	}
	err := readEvents(r, func(raw []byte) error {
		frame, done, err := s.event(raw)
		if err != nil {
			return err
		}
		if err := send(frame); err != nil {
			return err
		}
		if done {
			return errDone
		}
		return nil
	})
	if err == errDone {
		return nil
	}
	if err == nil {
		if len(s.pending) == 0 {
			return nil
		}
		err = io.ErrUnexpectedEOF
	}
	kind := "agentshield_error"
	if err == errBlocked {
		kind = "agentshield_blocked"
	}
	_ = send([]byte("data: {\"error\":{\"type\":\"" + kind + "\",\"message\":\"stream stopped\"}}\n\n"))
	return err
}
