package agent

import (
	"regexp"
	"strings"
)

var (
	// Mask credentials embedded in URLs: scheme://user:pass@host -> scheme://user:REDACTED@host
	reURLCreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:)([^/\s@]+)(@)`)

	// Mask key=value secrets on command lines (-Djavax.net.ssl.keyStorePassword=..., --password=..., API_KEY=...)
	reKVSecret = regexp.MustCompile(
		`(?i)((?:--|-D|/)?[A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|apikey|api_key|api-key|access_key|private_key|auth_key|client_secret|bearer|credential|passphrase)[A-Za-z0-9_.\-]*\s*=\s*)(\S+)`,
	)

	// Mask space-separated secret flags (--password foo, --token bar, --api-key baz, --secret qux)
	reFlagSecret = regexp.MustCompile(
		`(?i)((?:^|\s)--?(?:password|passwd|secret|token|api-key|apikey|access-key|client-secret|auth-token|vcenter-password)\s+)([^\s\-]\S*)`,
	)

	// Mask Authorization: Bearer <token> or Basic <token>
	reAuthHeader = regexp.MustCompile(`(?i)(Authorization:\s*(?:Bearer|Basic)\s+)(\S+)`)
)

// RedactCmdline masks passwords, API keys, tokens, and URL credentials from a process command line
// before the snapshot leaves the host.
func RedactCmdline(cmdline string) string {
	if strings.TrimSpace(cmdline) == "" {
		return cmdline
	}
	out := reURLCreds.ReplaceAllString(cmdline, "${1}REDACTED${3}")
	out = reAuthHeader.ReplaceAllString(out, "${1}REDACTED")
	out = reKVSecret.ReplaceAllString(out, "${1}REDACTED")
	out = reFlagSecret.ReplaceAllString(out, "${1}REDACTED")
	return out
}
