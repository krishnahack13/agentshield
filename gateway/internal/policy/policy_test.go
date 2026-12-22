package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestActionFor(t *testing.T) {
	p := Policy{Default: Allow, Rules: map[string]Action{"pii": Redact, "pii.email": Allow, "secret": Block}}
	cases := map[string]Action{
		"pii.email":             Allow,  // exact rule beats category
		"pii.pan":               Redact, // category rule
		"secret.aws_access_key": Block,
		"injection.classifier":  Allow, // default
	}
	for det, want := range cases {
		if got := p.ActionFor(det); got != want {
			t.Errorf("ActionFor(%q) = %q, want %q", det, got, want)
		}
	}
}

func TestStrictest(t *testing.T) {
	p := Default()
	if got := p.Strictest([]string{"pii.email", "secret.github_token"}); got != Block {
		t.Fatalf("got %q, want block", got)
	}
	if got := p.Strictest(nil); got != Allow {
		t.Fatalf("got %q, want allow", got)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	os.WriteFile(good, []byte(`{"rules":{"pii":"block"}}`), 0o600)
	p, err := Load(good)
	if err != nil {
		t.Fatal(err)
	}
	if p.Default != Allow || p.ActionFor("pii.email") != Block {
		t.Fatalf("unexpected policy %+v", p)
	}

	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"rules":{"pii":"delete"}}`), 0o600)
	if _, err := Load(bad); err == nil {
		t.Fatal("expected error for invalid action")
	}
}
