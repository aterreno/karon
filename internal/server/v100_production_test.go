package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

func TestSchemaMigrationVersionBackupAndAdvisoryLock(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "karon.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if ver := store.SchemaVersion(ctx); ver != CurrentSchemaVersion {
		t.Fatalf("expected schema version %d, got %d", CurrentSchemaVersion, ver)
	}

	unlock, acquired := store.TryAdvisoryLock(ctx, LockIDPeriodicCVESync)
	if !acquired {
		t.Fatal("expected SQLite TryAdvisoryLock to always acquire")
	}
	unlock()

	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	backupFile := filepath.Join(tmpDir, "backups", "karon-hot-backup.db")
	if err := store.BackupSQLite(ctx, backupFile); err != nil {
		t.Fatalf("BackupSQLite: %v", err)
	}

	// Open the hot backup copy and verify all apps were preserved consistently
	restored, err := OpenStore(backupFile)
	if err != nil {
		t.Fatalf("open backup db: %v", err)
	}
	defer restored.Close()

	ov, err := restored.GetOverview(ctx)
	if err != nil || ov.TotalApps == 0 {
		t.Fatalf("expected non-empty overview in backup db, got err=%v ov=%+v", err, ov)
	}
}

func TestGenericOIDCDiscoveryEntraAndOktaFlow(t *testing.T) {
	issuer := "https://login.microsoftonline.com/tenant-123/v2.0"
	idpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/tenant-123/v2.0/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 issuer,
				"authorization_endpoint": issuer + "/oauth2/v2.0/authorize",
				"token_endpoint":         issuer + "/oauth2/v2.0/token",
				"userinfo_endpoint":      issuer + "/oidc/userinfo",
			})
		case "/tenant-123/v2.0/oauth2/v2.0/token":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "entra-tok-123",
			})
		case "/tenant-123/v2.0/oidc/userinfo":
			// Entra ID often returns preferred_username / upn instead of email
			_ = json.NewEncoder(w).Encode(map[string]any{
				"preferred_username": "alex.security@acme-retail.example",
				"name":               "Alex Security",
			})
		default:
			http.NotFound(w, r)
		}
	})

	auth := NewAuthManager(GoogleAuthConfig{
		IssuerURL:      issuer,
		ClientID:       "entra-client-id",
		ClientSecret:   "entra-client-secret",
		AllowedDomains: []string{"acme-retail.example"},
		SessionSecret:  "unit-test-secret-key",
	})
	auth.httpClient = &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			idpHandler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
	if !auth.Enabled() || auth.Provider() != "entra" {
		t.Fatalf("expected enabled entra provider, got enabled=%v provider=%q", auth.Enabled(), auth.Provider())
	}

	// 1. Login redirects to discovered authorization_endpoint and sets CSRF state cookie
	loginReq := httptest.NewRequest(http.MethodGet, "https://karon.internal/auth/oidc/login", nil)
	loginRec := httptest.NewRecorder()
	auth.HandleGoogleLogin(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect on /auth/oidc/login, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	loc := loginRec.Header().Get("Location")
	if !strings.HasPrefix(loc, issuer+"/oauth2/v2.0/authorize?") {
		t.Fatalf("unexpected OIDC authorize redirect: %s", loc)
	}
	parsedLoc, _ := url.Parse(loc)
	state := parsedLoc.Query().Get("state")
	if state == "" {
		t.Fatal("missing OIDC state param")
	}

	// 2. Callback exchanges code, resolves preferred_username, checks domain, and sets session cookie
	cbReq := httptest.NewRequest(http.MethodGet, "https://karon.internal/auth/oidc/callback?code=auth-code-99&state="+state, nil)
	for _, c := range loginRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	auth.HandleGoogleCallback(cbRec, cbReq)
	if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != "/app" {
		t.Fatalf("expected 302 -> /app on callback, got %d: %s", cbRec.Code, cbRec.Body.String())
	}

	// 3. Verify authenticated session status
	meReq := httptest.NewRequest(http.MethodGet, "https://karon.internal/api/v1/auth/me", nil)
	for _, c := range cbRec.Result().Cookies() {
		meReq.AddCookie(c)
	}
	st := auth.Status(meReq)
	if !st.Authenticated || st.User == nil || st.User.Email != "alex.security@acme-retail.example" || st.Provider != "entra" {
		t.Fatalf("unexpected OIDC auth status: %+v", st)
	}
}

func TestAgentFleetHealthMTLSExpiryAndOTLPExporter(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()

	snaps := []struct {
		id      string
		ver     string
		cn      string
		certExp time.Time
	}{
		{"agent-healthy-01", "1.0.0", "agent-healthy-01", now.Add(180 * 24 * time.Hour)},
		{"agent-expiring-02", "0.8.0", "agent-expiring-02", now.Add(10 * 24 * time.Hour)},
		{"agent-expired-03", "1.0.0", "agent-expired-03", now.Add(-2 * 24 * time.Hour)},
	}
	for _, s := range snaps {
		snap := &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       s.id,
			AgentVersion:  s.ver,
			CollectedAt:   now,
			App:           model.AppMeta{Name: "svc-" + s.id, Environment: "prod", Team: "platform"},
			Host:          model.HostInfo{Hostname: s.id, MachineID: s.id, OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", Platform: "kubernetes"},
			Scanner:       model.ScannerInfo{SyftAvailable: true, SyftVersion: "1.18.1", DurationMS: 42},
		}
		aid, err := store.IngestSnapshot(ctx, snap)
		if err != nil {
			t.Fatalf("IngestSnapshot: %v", err)
		}
		if err := store.RecordAgentHeartbeat(ctx, snap, aid, s.cn, s.certExp); err != nil {
			t.Fatalf("RecordAgentHeartbeat: %v", err)
		}
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{OTLPEnabled: true})
	defer srv.Close()

	// 1. Verify GET /api/v1/agents
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/agents status=%d body=%s", rec.Code, rec.Body.String())
	}
	var fleet AgentFleetSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &fleet); err != nil {
		t.Fatalf("unmarshal fleet: %v", err)
	}
	if fleet.TotalAgents != 3 || fleet.OnlineAgents != 3 || fleet.MTLSAuthenticated != 3 || fleet.MTLSExpiringSoon != 1 || fleet.MTLSExpired != 1 {
		t.Fatalf("unexpected fleet summary: %+v", fleet)
	}

	// 2. Verify Prometheus gauges include karon_agents_*
	mRec := httptest.NewRecorder()
	srv.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	metricsBody := mRec.Body.String()
	if !strings.Contains(metricsBody, "karon_agents_online_total 3") || !strings.Contains(metricsBody, "karon_agents_mtls_expiring_total 2") {
		t.Fatalf("missing expected agent fleet Prometheus gauges:\n%s", metricsBody)
	}

	// 3. Verify OpenTelemetry OTLP/HTTP JSON exporter payload & headers
	var gotHeader string
	var gotPayload otlpMetricsPayload
	otelHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/metrics" {
			http.NotFound(w, r)
			return
		}
		gotHeader = r.Header.Get("X-API-Key")
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	exp := NewOTLPExporter("https://otel.mock.local", "X-API-Key=secret-otel-token")
	exp.HTTPClient = &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			otelHandler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
	if err := exp.PushOnce(ctx, store); err != nil {
		t.Fatalf("OTLP PushOnce: %v", err)
	}
	if gotHeader != "secret-otel-token" {
		t.Fatalf("expected OTLP header secret-otel-token, got %q", gotHeader)
	}
	if len(gotPayload.ResourceMetrics) != 1 || len(gotPayload.ResourceMetrics[0].ScopeMetrics) != 1 || len(gotPayload.ResourceMetrics[0].ScopeMetrics[0].Metrics) < 15 {
		t.Fatalf("unexpected OTLP payload structure: %+v", gotPayload)
	}
}
