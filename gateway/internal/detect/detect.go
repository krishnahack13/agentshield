// Package detect finds sensitive or dangerous content in text sent to or
// returned by an LLM.
package detect

import (
	"regexp"
	"sort"
)

// Finding is one match produced by a detector.
type Finding struct {
	Detector string `json:"detector"` // detector name, e.g. "secret.aws_access_key"
	Category string `json:"category"` // "secret" or "pii"
	Start    int    `json:"start"`    // byte offset in the scanned text
	End      int    `json:"end"`
}

// Detector scans text and returns findings.
type Detector interface {
	Name() string
	Scan(text string) []Finding
}

// regexDetector is a Detector backed by a single regular expression.
type regexDetector struct {
	name     string
	category string
	re       *regexp.Regexp
	// valid optionally rejects regex matches that are not real hits.
	valid func(match string) bool
}

func (d regexDetector) Name() string { return d.name }

func (d regexDetector) Scan(text string) []Finding {
	var out []Finding
	for _, loc := range d.re.FindAllStringIndex(text, -1) {
		if d.valid != nil && !d.valid(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Finding{Detector: d.name, Category: d.category, Start: loc[0], End: loc[1]})
	}
	return out
}

// Defaults returns the built-in rule-based detectors.
func Defaults() []Detector {
	return []Detector{
		regexDetector{name: "secret.aws_access_key", category: "secret",
			re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		regexDetector{name: "secret.github_token", category: "secret",
			re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b`)},
		regexDetector{name: "secret.openai_key", category: "secret",
			re: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
		regexDetector{name: "secret.private_key", category: "secret",
			re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
		regexDetector{name: "pii.email", category: "pii",
			re: regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)},
		regexDetector{name: "pii.phone_in", category: "pii",
			re: regexp.MustCompile(`(?:\+91[\s-]?|\b0)?\b[6-9]\d{4}[\s-]?\d{5}\b`)},
		regexDetector{name: "pii.pan", category: "pii",
			re: regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`)},
		regexDetector{name: "pii.aadhaar", category: "pii",
			re:    regexp.MustCompile(`\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b`),
			valid: verhoeffValid},
	}
}

// ScanAll runs every detector and returns the findings ordered by position.
func ScanAll(text string, detectors []Detector) []Finding {
	var all []Finding
	for _, d := range detectors {
		all = append(all, d.Scan(text)...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Start < all[j].Start })
	return all
}

// Redact replaces every finding in text with a placeholder like
// [REDACTED:pii.email]. Overlapping findings are merged into the first one.
func Redact(text string, findings []Finding) string {
	if len(findings) == 0 {
		return text
	}
	sorted := append([]Finding(nil), findings...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Start < sorted[j].Start })

	var b []byte
	pos := 0
	for _, f := range sorted {
		if f.Start < pos { // overlaps a span already redacted
			if f.End > pos {
				pos = f.End
			}
			continue
		}
		b = append(b, text[pos:f.Start]...)
		b = append(b, "[REDACTED:"+f.Detector+"]"...)
		pos = f.End
	}
	b = append(b, text[pos:]...)
	return string(b)
}
