package detect

import (
	"strings"
	"testing"
)

func names(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Detector)
	}
	return out
}

func TestDefaults(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []string
	}{
		{"aws key", "key is AKIAIOSFODNN7EXAMPLE ok", []string{"secret.aws_access_key"}},
		{"github token", "token ghp_" + strings.Repeat("a", 36), []string{"secret.github_token"}},
		{"openai key", "use sk-proj-abcdefghijklmnopqrstuvwx", []string{"secret.openai_key"}},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE", []string{"secret.private_key"}},
		{"email", "mail me at test.user@example.com", []string{"pii.email"}},
		{"indian phone", "call +91 98765 43210 today", []string{"pii.phone_in"}},
		{"pan", "PAN ABCDE1234F", []string{"pii.pan"}},
		{"aadhaar valid checksum", "aadhaar 2345 6789 0124", []string{"pii.aadhaar"}},
		{"aadhaar bad checksum ignored", "order 2345 6789 0123", nil},
		{"clean text", "What is the capital of France?", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := names(ScanAll(tc.text, Defaults()))
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRedact(t *testing.T) {
	text := "email a@b.co and key AKIAIOSFODNN7EXAMPLE"
	got := Redact(text, ScanAll(text, Defaults()))
	want := "email [REDACTED:pii.email] and key [REDACTED:secret.aws_access_key]"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestRedactOverlap(t *testing.T) {
	text := "0123456789"
	fs := []Finding{{Detector: "a", Start: 2, End: 6}, {Detector: "b", Start: 4, End: 8}}
	if got, want := Redact(text, fs), "01[REDACTED:a]89"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
