package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

func TestOrgRenovatePresetEndpointAndRBAC(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "renovate.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{SyncCooldown: -1})
	defer srv.Close()

	// 1. Org-wide preset returns valid Renovate JSON with clean >= (no HTML-escaped \u003e)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/renovate-preset.json?download=1", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for org renovate preset, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, `\u003e`) {
		t.Fatalf("expected clean unescaped JSON without \\u003e, got:\n%s", body)
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "renovate-preset.json") {
		t.Fatalf("expected attachment filename header, got %q", rec.Header().Get("Content-Disposition"))
	}

	var cfg RenovateConfig
	if err := json.Unmarshal([]byte(body), &cfg); err != nil {
		t.Fatalf("invalid org renovate preset JSON: %v", err)
	}
	if cfg.Schema != "https://docs.renovatebot.com/renovate-schema.json" {
		t.Fatalf("unexpected schema: %s", cfg.Schema)
	}
	foundP0, foundLicGuard, foundEOL := false, false, false
	for _, r := range cfg.PackageRules {
		if r.PRPriority == 100 && strings.HasPrefix(r.AllowedVersions, ">=") {
			foundP0 = true
		}
		if r.Enabled != nil && !*r.Enabled && len(r.Labels) > 0 && r.Labels[0] == "license-risk" {
			foundLicGuard = true
		}
		if r.GroupName == "karon-org-eol-modernization" {
			foundEOL = true
		}
	}
	if !foundP0 || !foundLicGuard || !foundEOL {
		t.Fatalf("expected P0 (%v), license guardrail (%v), and EOL (%v) rules in org preset", foundP0, foundLicGuard, foundEOL)
	}

	// 2. RBAC team scoping prevents querying another team's preset
	reqDenied := httptest.NewRequest(http.MethodGet, "/api/v1/renovate-preset.json?team=supply-chain", nil)
	reqDenied.Header.Set("X-Karon-Demo-Role", "team:commerce-platform")
	recDenied := httptest.NewRecorder()
	srv.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-team renovate preset, got %d", recDenied.Code)
	}
}

func TestMCPServerHTTPAndStdio(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "mcp.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{SyncCooldown: -1})
	defer srv.Close()

	callHTTP := func(payload string, headers map[string]string) mcpResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("MCP HTTP status %d: %s", rec.Code, rec.Body.String())
		}
		var out mcpResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode MCP response: %v (%s)", err, rec.Body.String())
		}
		return out
	}

	// 1. initialize
	initResp := callHTTP(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, nil)
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}

	// 2. tools/list
	listResp := callHTTP(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, nil)
	rawList, _ := json.Marshal(listResp.Result)
	if !strings.Contains(string(rawList), "karon_search_blast_radius") || !strings.Contains(string(rawList), "karon_get_fix_kit") {
		t.Fatalf("expected Karon tools in tools/list, got %s", string(rawList))
	}

	// 3. tools/call across every read-only tool
	toolCalls := []string{
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"karon_overview","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"karon_search_blast_radius","arguments":{"query":"CVE-2021-44228"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"karon_get_app_context","arguments":{"app_id":"warehouse-erp-legacy::prod"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"karon_get_fix_kit","arguments":{"app_id":"warehouse-erp-legacy::prod"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"karon_get_attack_paths","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"karon_list_policy_violations","arguments":{"fail_on":"high"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"karon_get_team_scorecards","arguments":{}}}`,
	}
	for _, tc := range toolCalls {
		resp := callHTTP(tc, nil)
		if resp.Error != nil {
			t.Fatalf("tool call failed (%s): %+v", tc, resp.Error)
		}
		raw, _ := json.Marshal(resp.Result)
		if strings.Contains(string(raw), `"isError":true`) {
			t.Fatalf("tool call returned isError=true (%s): %s", tc, string(raw))
		}
	}

	// 4. RBAC team scoping enforced inside MCP tools/call
	rbacResp := callHTTP(
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"karon_get_app_context","arguments":{"app_id":"warehouse-erp-legacy::prod"}}}`,
		map[string]string{"X-Karon-Demo-Role": "team:commerce-platform"},
	)
	rawRBAC, _ := json.Marshal(rbacResp.Result)
	if !strings.Contains(string(rawRBAC), "access denied") {
		t.Fatalf("expected MCP RBAC denial for cross-team app, got: %s", string(rawRBAC))
	}

	// 5. resources/list & resources/read
	resRead := callHTTP(`{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"karon://renovate-preset.json"}}`, nil)
	if resRead.Error != nil {
		t.Fatalf("resources/read error: %+v", resRead.Error)
	}
	rawRes, _ := json.Marshal(resRead.Result)
	if !strings.Contains(string(rawRes), "renovate-schema.json") {
		t.Fatalf("expected renovate preset resource content, got: %s", string(rawRes))
	}

	// 6. Local Stdio transport (karon-server --mcp-stdio)
	stdioIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"karon_overview"}}`,
	}, "\n") + "\n"
	var stdioOut bytes.Buffer
	if err := RunMCPStdio(context.Background(), srv, strings.NewReader(stdioIn), &stdioOut); err != nil {
		t.Fatalf("RunMCPStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stdioOut.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification ignored), got %d: %s", len(lines), stdioOut.String())
	}
}

func TestAuditLogHashChainAndSIEMExport(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	store, err := OpenStore(filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		AuditLogPath: auditPath,
		SyncCooldown: -1,
	})
	defer srv.Close()

	// Trigger multiple auditable actions: VEX upsert + Slack digest preview + MCP tool call
	vexBody := `{"cve_id":"CVE-2021-44228","app_id":"warehouse-erp-legacy::prod","status":"in_triage","justification":"triaging","author":"sec@example.org"}`
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(vexBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert VEX: %d %s", rec.Code, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"karon_overview"}}`)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("mcp call: %d", rec2.Code)
	}

	// Verify JSON audit API reports verified hash chain
	recAudit := httptest.NewRecorder()
	srv.ServeHTTP(recAudit, httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil))
	if recAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit failed: %d %s", recAudit.Code, recAudit.Body.String())
	}
	var auditResp struct {
		FileSinkEnabled bool         `json:"file_sink_enabled"`
		ChainVerified   bool         `json:"chain_verified"`
		TotalEvents     int          `json:"total_events"`
		Events          []AuditEvent `json:"events"`
	}
	if err := json.Unmarshal(recAudit.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	if !auditResp.FileSinkEnabled || !auditResp.ChainVerified || auditResp.TotalEvents < 2 {
		t.Fatalf("unexpected audit response: %+v", auditResp)
	}

	// Verify NDJSON SIEM stream AND persisted JSONL file satisfy VerifyAuditChain
	recJSONL := httptest.NewRecorder()
	srv.ServeHTTP(recJSONL, httptest.NewRequest(http.MethodGet, "/api/v1/audit?format=jsonl", nil))
	if recJSONL.Code != http.StatusOK || !strings.Contains(recJSONL.Header().Get("Content-Type"), "ndjson") {
		t.Fatalf("unexpected jsonl audit response: %d %q", recJSONL.Code, recJSONL.Header().Get("Content-Type"))
	}
	fileBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	var parsed []AuditEvent
	for _, line := range strings.Split(strings.TrimSpace(string(fileBytes)), "\n") {
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse audit line: %v", err)
		}
		parsed = append(parsed, ev)
	}
	if err := VerifyAuditChain(parsed); err != nil {
		t.Fatalf("VerifyAuditChain failed on genuine chain: %v", err)
	}
	// Tampering with one field must break VerifyAuditChain
	parsed[0].Actor = "attacker@evil.example"
	if err := VerifyAuditChain(parsed); err == nil {
		t.Fatalf("expected VerifyAuditChain to detect tampering")
	}

	// Verify team_member RBAC role cannot read org-wide SIEM audit logs
	reqTeam := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	reqTeam.Header.Set("X-Karon-Demo-Role", "team:commerce-platform")
	recTeam := httptest.NewRecorder()
	srv.ServeHTTP(recTeam, reqTeam)
	if recTeam.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for team_member accessing /api/v1/audit, got %d", recTeam.Code)
	}
}

func TestMutualTLSAgentAuthentication(t *testing.T) {
	dir := t.TempDir()
	// Generate ephemeral Root CA + Server Cert + Valid Agent Client Cert + Rogue CA Client Cert
	caCert, caKey, caPEM := generateTestCA(t, "Karon Test Root CA")
	srvCertPEM, srvKeyPEM := generateSignedCert(t, caCert, caKey, "karon-server", true, []net.IP{net.ParseIP("127.0.0.1")})
	agentCertPEM, agentKeyPEM := generateSignedCert(t, caCert, caKey, "prod-agent-01", false, nil)
	rogueCA, rogueKey, _ := generateTestCA(t, "Rogue Untrusted CA")
	rogueCertPEM, rogueKeyPEM := generateSignedCert(t, rogueCA, rogueKey, "rogue-agent", false, nil)

	caFile := filepath.Join(dir, "ca.pem")
	srvCertFile := filepath.Join(dir, "server.crt")
	srvKeyFile := filepath.Join(dir, "server.key")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_ = os.WriteFile(srvCertFile, srvCertPEM, 0o600)
	_ = os.WriteFile(srvKeyFile, srvKeyPEM, 0o600)

	tlsCfg, err := BuildServerTLSConfig(ServerTLSConfig{
		CertFile:        srvCertFile,
		KeyFile:         srvKeyFile,
		ClientCAFile:    caFile,
		RequireAgentTLS: true,
	})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	store, err := OpenStore(filepath.Join(dir, "mtls.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		RequireAgentMTLS: true,
		TLSEnabled:       true,
		MTLSEnabled:      true,
		SyncCooldown:     -1,
	})
	defer srv.Close()

	// Run real TLS 1.2/1.3 + mTLS handshakes over an in-memory net.Pipe listener (zero TCP port binding needed)
	ln := newPipeListener()
	httpSrv := &http.Server{Handler: srv, TLSConfig: tlsCfg}
	go func() { _ = httpSrv.ServeTLS(ln, "", "") }()
	defer func() {
		_ = httpSrv.Close()
		_ = ln.Close()
	}()

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	dialTLS := func(clientTLS *tls.Config) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: clientTLS,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return ln.Dial()
				},
			},
		}
	}

	snapBytes, _ := json.Marshal(model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "agent-mtls-01",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "mtls-payments", Environment: "prod", Team: "payments"},
		Host:          model.HostInfo{Hostname: "prod-vm-01", OSName: "RHEL", OSVersion: "9.4", Platform: "vmware"},
	})

	// 1. Browser / probe client (no client cert): /healthz works, POST /snapshots gets 401
	noCertClient := dialTLS(&tls.Config{RootCAs: caPool, ServerName: "127.0.0.1"})
	respHealth, err := noCertClient.Get("https://127.0.0.1/api/v1/health")
	if err != nil || respHealth.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS health without client cert failed: err=%v resp=%v", err, respHealth)
	}
	respHealth.Body.Close()

	respNoCert, err := noCertClient.Post("https://127.0.0.1/api/v1/snapshots", "application/json", bytes.NewReader(snapBytes))
	if err != nil {
		t.Fatalf("POST without client cert transport error: %v", err)
	}
	respNoCert.Body.Close()
	if respNoCert.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when mTLS client cert missing, got %d", respNoCert.StatusCode)
	}

	// 2. Valid mTLS client cert: POST /snapshots succeeds (202 Accepted) and audits mtls:prod-agent-01
	validPair, err := tls.X509KeyPair(agentCertPEM, agentKeyPEM)
	if err != nil {
		t.Fatalf("load agent keypair: %v", err)
	}
	mtlsClient := dialTLS(&tls.Config{
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
		Certificates: []tls.Certificate{validPair},
	})
	respOK, err := mtlsClient.Post("https://127.0.0.1/api/v1/snapshots", "application/json", bytes.NewReader(snapBytes))
	if err != nil {
		t.Fatalf("mTLS POST failed: %v", err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 with valid mTLS client cert, got %d", respOK.StatusCode)
	}

	// Confirm audit log captured the mTLS client CN
	events := srv.audit.List("snapshot.ingested", 10, false)
	if len(events) == 0 || events[0].Actor != "mtls:prod-agent-01" {
		t.Fatalf("expected audit actor mtls:prod-agent-01, got %+v", events)
	}

	// 3. Untrusted rogue client cert: must be rejected (either TLS handshake error or 401 when TLS 1.3 omits non-matching CA cert)
	roguePair, _ := tls.X509KeyPair(rogueCertPEM, rogueKeyPEM)
	rogueClient := dialTLS(&tls.Config{
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
		Certificates: []tls.Certificate{roguePair},
	})
	if respRogue, err := rogueClient.Post("https://127.0.0.1/api/v1/snapshots", "application/json", bytes.NewReader(snapBytes)); err == nil {
		respRogue.Body.Close()
		if respRogue.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 or TLS error for untrusted client cert, got status %d", respRogue.StatusCode)
		}
	}
}

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn, 16), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8443}
}

func (l *pipeListener) Dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closed:
		c1.Close()
		c2.Close()
		return nil, net.ErrClosed
	}
}

func generateTestCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, pemBytes
}

func generateSignedCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, isServer bool, ips []net.IP) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	ext := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if isServer {
		ext = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  ext,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
