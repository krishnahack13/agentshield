package inspect

import (
	"encoding/json"
	"sort"
)

func (s *streamState) transform(c *ChatResponse) error {
	for _, choice := range c.Choices {
		finish := choice["finish_reason"]
		final := len(finish) > 0 && string(finish) != "null"
		var failure error
		visited := false
		one := ChatResponse{Choices: []map[string]json.RawMessage{choice}}
		err := one.DeltaTexts(func(i int, text string) string {
			visited = true
			var out string
			out, failure = s.push(i, text, final)
			return out
		})
		if err != nil {
			return err
		}
		if failure != nil {
			return failure
		}
		// Most providers send an empty delta with the finish reason.
		if final && !visited {
			var i int
			if err := json.Unmarshal(choice["index"], &i); err != nil {
				return err
			}
			tail, err := s.push(i, "", true)
			if err != nil {
				return err
			}
			if tail != "" {
				var delta map[string]json.RawMessage
				if err := json.Unmarshal(choice["delta"], &delta); err != nil {
					return err
				}
				delta["content"] = mustJSON(tail)
				choice["delta"] = mustJSON(delta)
			}
		}
	}
	return nil
}

// event drains outstanding choices before [DONE] for providers that
// omit finish_reason. Never send a success marker after a policy block.
func (s *streamState) event(raw []byte) ([]byte, bool, error) {
	frame, done, err := transformEvent(raw, s.transform)
	if err != nil || !done || len(s.pending) == 0 {
		return frame, done, err
	}
	var ids []int
	for i := range s.pending {
		ids = append(ids, i)
	}
	sort.Ints(ids)
	var choices []map[string]any
	for _, i := range ids {
		tail, err := s.push(i, "", true)
		if err != nil {
			return nil, false, err
		}
		choices = append(choices, map[string]any{"index": i, "delta": map[string]string{"content": tail}})
	}
	data := mustJSON(map[string]any{"choices": choices})
	return append(append([]byte("data: "), data...), append([]byte("\n\n"), frame...)...), true, nil
}
