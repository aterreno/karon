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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/agent"
	"github.com/karon-sh/karon/internal/model"
)

func TestMultiTenantScopingAndPostgresRLSDDL(t *testing.T) {
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	// Default OSS context resolves cleanly to "default"
	if got := TenantFromContext(ctx); got != DefaultTenantID {
		t.Fatalf("expected default tenant, got %q", got)
	}
	if got := NormalizeTenantID("Acme-Prod_01"); got != "acme-prod_01" {
		t.Fatalf("unexpected normalized tenant: %q", got)
	}
	if got := NormalizeTenantID("bad; DROP TABLE apps;"); got != DefaultTenantID {
		t.Fatalf("invalid tenant must fall back to default, got %q", got)
	}

	// Verify PostgreSQL RLS DDL covers all tenant-scoped tables
	ddl := GeneratePostgresRLSDDL()
	if len(ddl) != len(TenantScopedTables)*3 {
		t.Fatalf("expected %d RLS statements, got %d", len(TenantScopedTables)*3, len(ddl))
	}
	joined := strings.Join(ddl, "\n")
	if !strings.Contains(joined, "ENABLE ROW LEVEL SECURITY") || !strings.Contains(joined, "app.current_tenant") {
		t.Fatalf("missing Postgres RLS clauses: %s", joined)
	}

	// Ingest snapshots under two distinct tenant contexts via TenantResolver middleware
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		TenantResolver: func(r *http.Request) string {
			return r.Header.Get("X-Tenant-ID")
		},
	})

	for _, tc := range []struct{ tenant, app string }{
		{"acme-retail", "checkout-api"},
		{"globex-bank", "ledger-core"},
	} {
		snap := &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       "agent-" + tc.tenant,
			CollectedAt:   time.Now().UTC(),
			App:           model.AppMeta{Name: tc.app, Environment: "prod", Team: "platform"},
			Host:          model.HostInfo{Hostname: tc.tenant + "-01", MachineID: tc.tenant + "-01", OS: "linux"},
		}
		raw, _ := json.Marshal(snap)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tenant-ID", tc.tenant)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted && rec.Code != http.StatusOK {
			t.Fatalf("ingest for tenant %s failed (%d): %s", tc.tenant, rec.Code, rec.Body.String())
		}
	}

	tenants, err := store.ListTenants(ctx)
	if err != nil || len(tenants) != 2 || tenants[0] != "acme-retail" || tenants[1] != "globex-bank" {
		t.Fatalf("expected [acme-retail globex-bank] tenants persisted, got %v (err=%v)", tenants, err)
	}
}

func TestAgentEnrollmentTokensAndZeroRestartRotation(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "enroll.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	caDir := t.TempDir()
	ca, err := LoadOrCreateEnrollmentCA(filepath.Join(caDir, "ca.crt"), filepath.Join(caDir, "ca.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateEnrollmentCA: %v", err)
	}
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		APIKey:       "agent-rotate-key",
		EnrollmentCA: ca,
	})

	// 1. Admin mints a single-use bootstrap enrollment token
	tokRec := httptest.NewRecorder()
	tokReq := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/tokens", strings.NewReader(`{"label":"web-fleet","app_name":"checkout","environment":"prod","team":"retail","max_uses":1,"ttl_minutes":30}`))
	srv.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/enrollment/tokens returned %d: %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp EnrollmentTokenResponse
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tokResp.Token, "krn_enroll_") || !strings.Contains(tokResp.EnrollCommand, "--enroll-token=") {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	// 2. Agent enrolls using in-memory RoundTripper routing straight to srv.ServeHTTP
	inMemClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}
	enrollDir := filepath.Join(t.TempDir(), "pki")
	res, err := agent.EnrollAgent(context.Background(), "https://karon.internal", tokResp.Token, "prod-web-01", enrollDir, inMemClient)
	if err != nil {
		t.Fatalf("EnrollAgent: %v", err)
	}
	if res.CommonName != "agent:prod-web-01" || res.AppName != "checkout" || res.Team != "retail" {
		t.Fatalf("unexpected EnrollResult: %+v", res)
	}
	if _, err := tls.LoadX509KeyPair(res.ClientCertPath, res.ClientKeyPath); err != nil {
		t.Fatalf("enrolled mTLS keypair invalid: %v", err)
	}

	// 3. Reusing the single-use token MUST fail (401)
	if _, err := agent.EnrollAgent(context.Background(), "https://karon.internal", tokResp.Token, "attacker-box", filepath.Join(t.TempDir(), "pki2"), inMemClient); err == nil {
		t.Fatal("expected single-use enrollment token replay to fail")
	}

	// 4. Verify zero-restart mTLS certificate rotation using verified peer TLS identity
	certBytes, _ := os.ReadFile(res.ClientCertPath)
	blk, _ := pem.Decode(certBytes)
	peerCert, _ := x509.ParseCertificate(blk.Bytes)

	_, newCSRPEM, err := agent.GenerateAgentCSR("agent:prod-web-01")
	if err != nil {
		t.Fatal(err)
	}
	rotBody, _ := json.Marshal(map[string]string{"csr_pem": string(newCSRPEM)})
	rotReq := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/rotate", bytes.NewReader(rotBody))
	rotReq.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{peerCert},
		VerifiedChains:   [][]*x509.Certificate{{peerCert, ca.Cert}},
	}
	rotRec := httptest.NewRecorder()
	srv.ServeHTTP(rotRec, rotReq)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/enrollment/rotate returned %d: %s", rotRec.Code, rotRec.Body.String())
	}
	var rotResp AgentEnrollResponse
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rotResp)
	if rotResp.CommonName != "agent:prod-web-01" || rotResp.ClientCertPEM == "" {
		t.Fatalf("unexpected rotation response: %+v", rotResp)
	}
	if needs, _, _, err := agent.CertNeedsRotation(res.ClientCertPath, 100*24*time.Hour); err != nil || !needs {
		t.Fatalf("expected CertNeedsRotation(100d)=true for 90d cert, got needs=%v err=%v", needs, err)
	}
}

func TestMultiEnclaveFederationSignedRollup(t *testing.T) {
	ctx := context.Background()
	spokeStore, err := OpenStore(filepath.Join(t.TempDir(), "spoke.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer spokeStore.Close()
	hubStore, err := OpenStore(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer hubStore.Close()

	// Seed one live workload inside the isolated PCI CDE spoke enclave
	if _, err := spokeStore.IngestSnapshot(ctx, &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "pci-agent-01",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "card-vault-api", Environment: "prod", Team: "payments"},
		Host:          model.HostInfo{Hostname: "cde-vault-01", MachineID: "cde-vault-01", OS: "linux", Platform: "vmware"},
		Processes:     []model.ProcessInfo{{PID: 50, Name: "java", Runtime: "java", RuntimeVersion: "21.0.4", ServedDir: "/opt/vault"}},
	}); err != nil {
		t.Fatal(err)
	}

	const signingSecret = "super-secret-enclave-hmac-key"
	hubSrv := NewServerWithOptions(hubStore, NewCVEEnricher(hubStore), ServerOptions{
		APIKey:           "hub-api-key",
		HubSigningSecret: signingSecret,
	})
	inMemClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			hubSrv.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}

	// 1. Wrong HMAC signature MUST be rejected with 401
	if _, err := spokeStore.ShipEnclaveRollup(ctx, FederationHubConfig{
		HubURL:        "https://hub.karon.internal",
		EnclaveID:     "pci-cde-eu",
		Region:        "eu-west-2",
		APIKey:        "hub-api-key",
		SigningSecret: "wrong-secret",
	}, inMemClient); err == nil {
		t.Fatal("expected invalid HMAC signature to be rejected by federation hub")
	}

	// 2. Valid signed gzipped rollup succeeds and propagates enclave app + status to hub
	bundle, err := spokeStore.ShipEnclaveRollup(ctx, FederationHubConfig{
		HubURL:        "https://hub.karon.internal",
		EnclaveID:     "pci-cde-eu",
		Region:        "eu-west-2",
		Description:   "Isolated PCI-DSS CDE Enclave",
		APIKey:        "hub-api-key",
		SigningSecret: signingSecret,
	}, inMemClient)
	if err != nil || bundle.AppsCount != 1 {
		t.Fatalf("ShipEnclaveRollup failed: bundle=%+v err=%v", bundle, err)
	}

	rec := httptest.NewRecorder()
	hubSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/federation/enclaves", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/federation/enclaves returned %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		TotalEnclaves int                 `json:"total_enclaves"`
		Enclaves      []EnclaveStatusView `json:"enclaves"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if listResp.TotalEnclaves != 1 || listResp.Enclaves[0].EnclaveID != "pci-cde-eu" || listResp.Enclaves[0].Status != "online" {
		t.Fatalf("unexpected federation enclave list: %+v", listResp)
	}
	hubApps, _ := hubStore.ListApps(ctx, "", "", "")
	if len(hubApps) != 1 || hubApps[0].Name != "card-vault-api" || hubApps[0].Tags["enclave"] != "pci-cde-eu" {
		t.Fatalf("expected hub to contain federated enclave app tagged pci-cde-eu, got %+v", hubApps)
	}
}

func TestSCIMProvisioningDynamicRBACAndInstantDeprovisioning(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "scim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	authMgr := NewAuthManager(GoogleAuthConfig{
		ClientID:      "cid",
		ClientSecret:  "csec",
		SessionSecret: "test-session-secret-0123456789abcdef",
	})
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth:      authMgr,
		SCIMToken: "scim-secret-token",
	})

	doSCIM := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer scim-secret-token")
		req.Header.Set("Content-Type", "application/scim+json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Unauthorized SCIM request rejected
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing SCIM bearer token, got %d", unauthRec.Code)
	}

	// 1. Provision user alice@acme.io via SCIM 2.0
	uRec := doSCIM(http.MethodPost, "/scim/v2/Users", `{"userName":"alice@acme.io","displayName":"Alice Engineer","active":true,"emails":[{"value":"alice@acme.io","primary":true}]}`)
	if uRec.Code != http.StatusCreated {
		t.Fatalf("SCIM create user returned %d: %s", uRec.Code, uRec.Body.String())
	}
	var createdUser SCIMUser
	_ = json.Unmarshal(uRec.Body.Bytes(), &createdUser)

	// 2. Provision group "karon-team-payments" containing Alice -> dynamically grants team_member:[payments]
	gRec := doSCIM(http.MethodPost, "/scim/v2/Groups", `{"displayName":"karon-team-payments","members":[{"value":"`+createdUser.ID+`"}]}`)
	if gRec.Code != http.StatusCreated {
		t.Fatalf("SCIM create group returned %d: %s", gRec.Code, gRec.Body.String())
	}

	acc, found, revoked := store.ResolveSCIMAccess(context.Background(), "alice@acme.io")
	if !found || revoked || acc.Role != "team_member" || len(acc.AllowedTeams) != 1 || acc.AllowedTeams[0] != "payments" {
		t.Fatalf("expected SCIM dynamic RBAC team_member:[payments], got acc=%+v found=%v revoked=%v", acc, found, revoked)
	}

	// 3. Instant deprovisioning via SCIM PATCH active=false revokes SSO session immediately!
	pRec := doSCIM(http.MethodPatch, "/scim/v2/Users/"+createdUser.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)
	if pRec.Code != http.StatusOK {
		t.Fatalf("SCIM PATCH deactivate returned %d: %s", pRec.Code, pRec.Body.String())
	}
	_, _, revokedNow := store.ResolveSCIMAccess(context.Background(), "alice@acme.io")
	if !revokedNow {
		t.Fatal("expected immediate revocation after SCIM active=false patch")
	}

	// Verify signed SSO cookie for deprovisioned user gets 403 Forbidden immediately on read API
	cookieVal := authMgr.signSessionToken(SessionUser{Email: "alice@acme.io", Name: "Alice", Domain: "acme.io", Exp: time.Now().Add(time.Hour).Unix()})
	apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	apiReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookieVal})
	apiRec := httptest.NewRecorder()
	srv.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for SCIM-deprovisioned SSO user, got %d: %s", apiRec.Code, apiRec.Body.String())
	}

	// Unused imports guard for x509/pkix/ecdsa/elliptic if needed
	_ = pkix.Name{}
	_ = ecdsa.GenerateKey
	_ = elliptic.P256
	_ = rand.Reader
}
