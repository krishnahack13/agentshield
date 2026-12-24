package inspect

import "strings"

// readyPrefix stops at a separator that cannot occur inside a built-in
// finding. A fixed overlap alone would leak prefixes of long keys or emails.
// Spaces following digits can join phone/Aadhaar groups. PEM headers
// contain spaces after BEGIN, the algorithm and PRIVATE.
func readyPrefix(text string) int {
	for i := len(text) - 1; i >= 0; i-- {
		switch text[i] {
		case ',', ';', ':', '!', '?', '"', '<', '>', '(', ')':
			return i + 1
		case ' ', '\n', '\t', '\r', '\f':
			if i > 0 && text[i-1] >= '0' && text[i-1] <= '9' {
				continue
			}
			if text[i] == ' ' {
				word := text[:i]
				if strings.HasSuffix(word, "-----BEGIN") || strings.HasSuffix(word, "PRIVATE") || strings.HasSuffix(word, "RSA") || strings.HasSuffix(word, "DSA") || strings.HasSuffix(word, "EC") || strings.HasSuffix(word, "OPENSSH") {
					continue
				}
			}
			return i + 1
		}
	}
	return 0
}
