package agent

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karon-sh/karon/internal/model"
)

func TestV110Wave2AgentSecurityAndHardening(t *testing.T) {
	// 1. LPE Guard: execVersion MUST refuse to execute untrusted /tmp binaries & /proc/<pid>/exe
	tmpDir := t.TempDir()
	evilBin := filepath.Join(tmpDir, "python3")
	marker := filepath.Join(tmpDir, "pwned")
	script := "#!/bin/sh\ntouch " + marker + "\necho Python 3.99.0\n"
	if err := os.WriteFile(evilBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	crawler := NewProcessCrawler(DefaultConfig())
	if vr := crawler.execVersion(evilBin, "--version"); vr.version != "" {
		t.Fatalf("CRITICAL: execVersion executed untrusted binary in temp dir! got %+v", vr)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("CRITICAL LPE: untrusted binary created marker file %s!", marker)
	}
	if _, _, ok := isTrustedExecutable("/proc/1/exe"); ok {
		t.Fatal("CRITICAL: isTrustedExecutable must always reject /proc/<pid>/exe")
	}

	// 2. Comprehensive Secret Redaction Coverage (all previously bypassed vectors)
	secretCases := []struct {
		name   string
		input  string
		secret string
	}{
		{"prefixed flag zosmf", "karon-agent --zosmf-password superSecret99 --once", "superSecret99"},
		{"prefixed flag oidc", "karon-server --oidc-client-secret oidc_val_88 --addr :8080", "oidc_val_88"},
		{"quoted multi-word password", `app --password "my secret phrase" --port 8080`, "phrase"},
		{"redis password-only url", "redis-cli -u redis://:redisPass77@cache.internal:6379", "redisPass77"},
		{"github token url", "git clone https://ghp_1234567890abcdefghijklmnop@github.com/org/repo", "ghp_1234567890abcdefghijklmnop"},
		{"short flag -a", "redis-cli -a cacheSecret42 ping", "cacheSecret42"},
		{"short flag -u", "curl -u admin:curlPass55 https://api.internal", "curlPass55"},
		{"query SAS sig", "curl https://acct.blob.core.windows.net/c?sig=AbCdEf123456%3D", "AbCdEf123456"},
		{"x-api-key header", `curl -H "X-API-Key: headerSecretKey99" https://api.internal`, "headerSecretKey99"},
		{"raw JWT", "node app.js eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"},
		{"raw AWS key", "aws AKIAIOSFODNN7EXAMPLE s3 ls", "AKIAIOSFODNN7EXAMPLE"},
		{"raw Slack token", "curl xoxb-1234567890-abcdefghij", "xoxb-1234567890-abcdefghij"},
	}
	for _, tc := range secretCases {
		redacted, cnt := RedactCmdlineWithCount(tc.input)
		if cnt == 0 || strings.Contains(redacted, tc.secret) {
			t.Fatalf("[%s] secret leaked! count=%d redacted=%q", tc.name, cnt, redacted)
		}
	}

	// 3. SanitizeRepoURL strips query tokens and SCP credentials
	if got := SanitizeRepoURL("https://user:pat123@github.com/org/repo.git?access_token=tok999#frag"); strings.Contains(got, "pat123") || strings.Contains(got, "tok999") {
		t.Fatalf("SanitizeRepoURL leaked token/query: %q", got)
	}
	if got := SanitizeRepoURL("oauth2:glpat-secret123@gitlab.com:org/repo.git"); strings.Contains(got, "glpat-secret123") || got != "https://gitlab.com/org/repo" {
		t.Fatalf("SanitizeRepoURL leaked SCP token: %q", got)
	}

	// 4. NewClientWithTLS rejects half-configured mTLS & normalizes trailing slash
	if _, err := NewClientWithTLS("https://karon.internal/", "k", TLSConfig{ClientCert: "/tmp/a.crt"}); err == nil {
		t.Fatal("expected error for half-configured mTLS (cert without key)")
	}
	cli := NewClient("https://karon.internal///", "k")
	if cli.serverURL != "https://karon.internal" {
		t.Fatalf("expected trimmed serverURL, got %q", cli.serverURL)
	}

	// 5. FlushSpool evicts permanent 400 payloads instead of deadlocking queue forever
	spoolDir := t.TempDir()
	cli.SetSpoolDir(spoolDir)
	cli.maxAttempts = 1
	calls := 0
	cli.httpClient = &http.Client{
		Transport: agentRTFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			code := http.StatusOK
			if calls == 1 {
				code = http.StatusBadRequest
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewBufferString("resp")), Header: http.Header{}}, nil
		}),
	}
	_ = cli.spoolPayload([]byte("bad-payload"))
	_ = cli.spoolPayload([]byte("good-payload"))
	flushed := cli.FlushSpool(context.Background())
	if flushed != 1 {
		t.Fatalf("expected 1 good snapshot flushed after evicting 400 bad payload, got flushed=%d", flushed)
	}
	entries, _ := os.ReadDir(spoolDir)
	if len(entries) != 0 {
		t.Fatalf("expected empty spool after eviction + flush, got %d files", len(entries))
	}

	// 6. Per-port exposure in posture.go avoids false debug-port alert when debugger is loopback-only
	findings := AuditProcessPosture(model.HostInfo{OS: "linux"}, []model.ProcessInfo{{
		PID:               123,
		Name:              "node",
		Runtime:           "nodejs",
		Exposure:          "network",
		ListeningPorts:    []uint32{8080, 9229},
		ListeningBindings: []string{"0.0.0.0:8080", "127.0.0.1:9229"},
	}})
	for _, f := range findings {
		if f.CheckID == "debug-port-exposed" {
			t.Fatalf("false positive debug-port-exposed when port 9229 is bound to 127.0.0.1: %+v", f)
		}
	}

	// 7. IPv6 IIS binding regex parses [::]:443:
	if m := reIISBinding.FindStringSubmatch("[::]:443:shop.example.com"); len(m) != 2 || m[1] != "443" {
		t.Fatalf("reIISBinding failed to parse IPv6 binding: %v", m)
	}

	// 8. --scan-image dir:<path> does NOT leak host OS packages
	appDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(appDir, "package.json"), []byte(`{"name":"demo","dependencies":{"lodash":"4.17.21"}}`), 0o644)
	cfg := DefaultConfig()
	cfg.Scan.UseSyft = false
	cfg.Scan.ScanOSPackages = true
	snap, err := ScanContainerImage(context.Background(), "dir:"+appDir, cfg, "1.1.0")
	if err != nil {
		t.Fatalf("ScanContainerImage dir: %v", err)
	}
	for _, c := range snap.SBOM.Components {
		if c.Type == "operating-system" {
			t.Fatalf("ScanContainerImage dir: leaked host operating-system package %+v", c)
		}
	}
}

type agentRTFunc func(*http.Request) (*http.Response, error)

func (f agentRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
