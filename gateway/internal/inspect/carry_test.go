package inspect

import (
	"strings"
	"testing"
)

func TestReadyPrefixKeepsPartialFindings(t *testing.T) {
	for _, value := range []string{"-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "98765 43210", "2345 6789 0123", "+91 98765 43210", "sk-" + strings.Repeat("a", 512), "a+b@example.org"} {
		for i := 1; i <= len(value); i++ {
			if n := readyPrefix("hello " + value[:i]); n != 6 {
				t.Fatalf("cut %q at %d", value[:i], n)
			}
		}
	}
	if readyPrefix("你好, next") != len("你好, ") {
		t.Fatal("lost UTF-8 boundary")
	}
}
