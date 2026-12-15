package agent

import (
	"regexp"
	"strings"
)

var (
	// 1. Mask credentials embedded in URLs:
	//    - scheme://user:pass@host -> scheme://user:REDACTED@host
	//    - scheme://:pass@host (Redis/AMQP password-only URL) -> scheme://:REDACTED@host
	reURLUserPass = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]*:)([^/\s@]+)(@)`)
	//    - https://ghp_xxx@github.com or https://token@host (token-only URLs with long/token-like userinfo)
	reURLTokenOnly = regexp.MustCompile(`(https?://)(gh[pousr]_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+|glpat-[A-Za-z0-9_\-]+|[A-Za-z0-9_\-]{20,})(@)`)

	// 2. Mask query-string secrets (?sig=..., ?access_token=..., ?api_key=..., ?token=..., ?key=...)
	reQuerySecret = regexp.MustCompile(`(?i)([?&](?:sig|sv_sig|access_token|api_key|apikey|token|secret|password|auth|key)=)([^&\s"']+)`)

	// 3. Mask Authorization / API-Key HTTP headers (Bearer, Basic, Token, ApiKey, Digest, X-API-Key, etc.)
	reAuthHeader = regexp.MustCompile(`(?i)((?:Authorization:\s*(?:Bearer|Basic|Token|ApiKey|Digest)|X-API-Key:|Api-Token:|DD-API-KEY:)\s*)("[^"]+"|'[^']+'|\S+)`)

	// 4. Mask key=value secrets on command lines (-Djavax.net.ssl.keyStorePassword=..., --password="foo bar", API_KEY=...)
	reKVSecret = regexp.MustCompile(
		`(?i)((?:--|-D|/)?[A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|apikey|api_key|api-key|access_key|private_key|auth_key|client_secret|bearer|credential|passphrase)[A-Za-z0-9_.\-]*\s*=\s*)("[^"]+"|'[^']+'|\S+)`,
	)

	// 5. Mask prefixed & unprefixed space-separated secret flags (--zosmf-password val, --oidc-client-secret "a b", --db-password -weird, --read-api-key tok)
	reFlagSecret = regexp.MustCompile(
		`(?i)((?:^|\s)--?[A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?key|passphrase)\s+)("[^"]+"|'[^']+'|\S+)`,
	)

	// 6. Mask common short credential flags (-p pass, redis-cli -a pass, curl -u user:pass)
	reShortFlagSecret = regexp.MustCompile(`((?:^|\s)(?:-[pau]|--user)\s+)("[^"]+"|'[^']+'|[^\s\-]\S*)`)

	// 7. Mask raw well-known high-entropy token/key formats even without flag names
	reRawJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)
	reRawAWSKey     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reRawGitHubTok  = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,})\b`)
	reRawSlackTok   = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`)
	reRawGCPKey     = regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)
	reRawPEMKey     = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// RedactCmdline masks passwords, API keys, tokens, JWTs, cloud keys, and URL credentials
// from a process command line before any snapshot leaves the host.
func RedactCmdline(cmdline string) string {
	redacted, _ := RedactCmdlineWithCount(cmdline)
	return redacted
}

// RedactCmdlineWithCount masks secrets from a process command line and returns how many
// credential matches were scrubbed (used for secret-in-cmdline posture checks without ever storing secrets).
func RedactCmdlineWithCount(cmdline string) (string, int) {
	if strings.TrimSpace(cmdline) == "" {
		return cmdline, 0
	}
	count := 0
	out := cmdline
	for _, item := range []struct {
		re   *regexp.Regexp
		repl string
	}{
		{reRawPEMKey, "REDACTED_PRIVATE_KEY"},
		{reURLUserPass, "${1}REDACTED${3}"},
		{reURLTokenOnly, "${1}REDACTED${3}"},
		{reQuerySecret, "${1}REDACTED"},
		{reAuthHeader, "${1}REDACTED"},
		{reKVSecret, "${1}REDACTED"},
		{reFlagSecret, "${1}REDACTED"},
		{reShortFlagSecret, "${1}REDACTED"},
		{reRawJWT, "REDACTED_JWT"},
		{reRawAWSKey, "REDACTED_AWS_KEY"},
		{reRawGitHubTok, "REDACTED_GIT_TOKEN"},
		{reRawSlackTok, "REDACTED_SLACK_TOKEN"},
		{reRawGCPKey, "REDACTED_GCP_KEY"},
	} {
		if matches := item.re.FindAllStringIndex(out, -1); len(matches) > 0 {
			count += len(matches)
			out = item.re.ReplaceAllString(out, item.repl)
		}
	}
	return out, count
}
