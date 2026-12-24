package inspect

import (
	"errors"
	"strings"

	"github.com/krishnahack13/agentshield/gateway/internal/policy"
)

var errBlocked = errors.New("stream blocked by policy")

type streamState struct {
	m       Middleware
	path    string
	pending map[int]string
}

// push holds only unfinished tokens. Reject excessive state instead of
// releasing a prefix the next delta might turn into a secret.
func (s *streamState) push(index int, delta string, final bool) (string, error) {
	text := s.pending[index] + delta
	end := len(text)
	if !final {
		end = readyPrefix(text)
	}
	delete(s.pending, index)
	if end < len(text) {
		if len(text)-end > 8192 || len(s.pending) >= 128 {
			return "", errors.New("stream carry limit exceeded")
		}
		if s.pending == nil {
			s.pending = make(map[int]string)
		}
		s.pending[index] = strings.Clone(text[end:])
	}
	if end == 0 {
		return "", nil
	}
	out := text[:end]
	action, _ := s.m.apply(s.path, "response", func(fn func(string, string) string) error {
		out = fn("assistant", out)
		return nil
	})
	if action == policy.Block {
		return "", errBlocked
	}
	return out, nil
}
