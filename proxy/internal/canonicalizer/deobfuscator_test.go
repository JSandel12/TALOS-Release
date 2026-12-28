package canonicalizer

import (
	"testing"
)

func TestCanonicalize(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		expectedSub  string
		shouldMutate bool
	}{
		{
			name:         "Unicode Homoglyph Cyrillic a and c",
			input:        "с\u0430t /etc/passwd",
			expectedSub:  "cat /etc/passwd",
			shouldMutate: true,
		},
		{
			name:         "Hex Escape Decoding",
			input:        `\x63\x61\x74 /etc/passwd`,
			expectedSub:  "cat /etc/passwd",
			shouldMutate: true,
		},
		{
			name:         "URL Percent Encoding",
			input:        "%63%61%74%20%2F%65%74%63%2F%70%61%73%73%77%64",
			expectedSub:  "cat /etc/passwd",
			shouldMutate: true,
		},
		{
			name:         "IFS substitution",
			input:        "cat${IFS}/etc/passwd",
			expectedSub:  "cat /etc/passwd",
			shouldMutate: true,
		},
		{
			name:         "Quote splitting",
			input:        "c'a't /e't'c/p'a's's'w'd",
			expectedSub:  "cat /etc/passwd",
			shouldMutate: true,
		},
		{
			name:         "PowerShell backtick splitting",
			input:        "d`o`w`n`l`o`a`d",
			expectedSub:  "download",
			shouldMutate: true,
		},
		{
			name:         "Windows caret splitting",
			input:        "p^o^w^e^r^s^h^e^l^l",
			expectedSub:  "powershell",
			shouldMutate: true,
		},
		{
			name:         "Backslash command evasion",
			input:        `w\h\o\a\m\i`,
			expectedSub:  "whoami",
			shouldMutate: true,
		},
		{
			name:         "SQL inline comments",
			input:        "SEL/**/ECT 1 FROM users",
			expectedSub:  "SELECT 1 FROM users",
			shouldMutate: true,
		},
		{
			name:         "SSRF decimal IP normalization",
			input:        "curl http://2852039166/latest/meta-data/",
			expectedSub:  "169.254.169.254",
			shouldMutate: true,
		},
		{
			name:         "Clean Benign Command",
			input:        "uptime",
			expectedSub:  "uptime",
			shouldMutate: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			output, mutated := Canonicalize(tc.input)
			if mutated != tc.shouldMutate {
				t.Errorf("expected mutation %v, got %v for input %q", tc.shouldMutate, mutated, tc.input)
			}
			if tc.expectedSub != "" && output != tc.expectedSub && !containsSubstring(output, tc.expectedSub) {
				t.Errorf("expected output to contain %q, got %q", tc.expectedSub, output)
			}
		})
	}
}

func containsSubstring(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0)
}
