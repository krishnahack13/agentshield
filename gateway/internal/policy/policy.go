// Package policy decides what the gateway does with detector findings.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Action is what happens to a request or response that has a finding.
type Action string

const (
	Allow  Action = "allow"  // pass through, but still record the finding
	Redact Action = "redact" // replace the matched text with a placeholder
	Block  Action = "block"  // reject the whole request or response
)

func (a Action) valid() bool { return a == Allow || a == Redact || a == Block }

// severity orders actions so the strictest one wins.
func (a Action) severity() int {
	switch a {
	case Block:
		return 2
	case Redact:
		return 1
	default:
		return 0
	}
}

// Policy maps detectors to actions.
//
// Rules are matched by exact detector name first ("pii.email"), then by
// category prefix ("pii"), then Default applies.
type Policy struct {
	Default Action            `json:"default"`
	Rules   map[string]Action `json:"rules"`
}

// Default is used when no policy file is configured: block leaked secrets,
// redact personal data.
func Default() Policy {
	return Policy{
		Default: Allow,
		Rules: map[string]Action{
			"secret": Block,
			"pii":    Redact,
		},
	}
}

// Load reads a JSON policy file.
func Load(path string) (Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy: %w", err)
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if p.Default == "" {
		p.Default = Allow
	}
	if !p.Default.valid() {
		return Policy{}, fmt.Errorf("policy %s: invalid default action %q", path, p.Default)
	}
	for k, a := range p.Rules {
		if !a.valid() {
			return Policy{}, fmt.Errorf("policy %s: rule %q has invalid action %q", path, k, a)
		}
	}
	return p, nil
}

// ActionFor returns the action for one detector name.
func (p Policy) ActionFor(detector string) Action {
	if a, ok := p.Rules[detector]; ok {
		return a
	}
	if i := strings.IndexByte(detector, '.'); i > 0 {
		if a, ok := p.Rules[detector[:i]]; ok {
			return a
		}
	}
	return p.Default
}

// Strictest returns the strictest action across the given detectors.
func (p Policy) Strictest(detectors []string) Action {
	out := Allow
	for _, d := range detectors {
		if a := p.ActionFor(d); a.severity() > out.severity() {
			out = a
		}
	}
	return out
}
