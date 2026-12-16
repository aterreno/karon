package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestGoogleSSOAuthFlowAndDemoMode(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. Demo mode (Google SSO unconfigured) stays completely open
	demoSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth: NewAuthManager(GoogleAuthConfig{DemoMode: true}),
	})
	recDemo := httptest.NewRecorder()
	demoSrv.ServeHTTP(recDemo, httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil))
	if recDemo.Code != http.StatusOK {
		t.Fatalf("demo /auth/me: got %d", recDemo.Code)
	}
	var demoStatus AuthStatus
	_ = json.Unmarshal(recDemo.Body.Bytes(), &demoStatus)
	if demoStatus.SSOEnabled || !demoStatus.DemoMode || !demoStatus.Authenticated {
		t.Fatalf("unexpected demo auth status: %+v", demoStatus)
	}

	// 2. Google SSO enabled with domain allow-list
	var mockUserEmail string
	authMgr := NewAuthManager(GoogleAuthConfig{
		ClientID:       "google-client-123",
		ClientSecret:   "google-secret-xyz",
		AllowedDomains: []string{"example.org"},
		SessionSecret:  "test-hmac-secret-key",
	})
	authMgr.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.String(), "oauth2.googleapis.com") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"mock-google-token"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"email":"` + mockUserEmail + `","email_verified":true,"name":"Alice Ops"}`)),
			}, nil
		}),
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		ReadAPIKey: "prom-scrape-key",
		Auth:       authMgr,
	})

	// Unauthenticated request -> 401
	recUnauth := httptest.NewRecorder()
	srv.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Google SSO enabled and no cookie, got %d", recUnauth.Code)
	}

	// ReadAPIKey still works for Prometheus /metrics scraper
	reqProm := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqProm.Header.Set("Authorization", "Bearer prom-scrape-key")
	recProm := httptest.NewRecorder()
	srv.ServeHTTP(recProm, reqProm)
	if recProm.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics with ReadAPIKey under SSO, got %d", recProm.Code)
	}

	// Start Google login -> capture state cookie
	recLogin := httptest.NewRecorder()
	srv.ServeHTTP(recLogin, httptest.NewRequest(http.MethodGet, "/auth/google/login", nil))
	if recLogin.Code != http.StatusFound || !strings.Contains(recLogin.Header().Get("Location"), "accounts.google.com") {
		t.Fatalf("expected 302 redirect to Google, got %d loc=%q", recLogin.Code, recLogin.Header().Get("Location"))
	}
	var stateCookie *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == stateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || stateCookie.Value == "" {
		t.Fatal("missing CSRF state cookie")
	}

	// Mismatched CSRF state -> 400
	reqBadState := httptest.NewRequest(http.MethodGet, "/auth/google/callback?state=wrong&code=abc", nil)
	reqBadState.AddCookie(stateCookie)
	recBadState := httptest.NewRecorder()
	srv.ServeHTTP(recBadState, reqBadState)
	if recBadState.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on CSRF state mismatch, got %d", recBadState.Code)
	}

	// Unauthorized email domain -> 403
	mockUserEmail = "intruder@outside.net"
	reqDenied := httptest.NewRequest(http.MethodGet, "/auth/google/callback?state="+stateCookie.Value+"&code=abc", nil)
	reqDenied.AddCookie(stateCookie)
	recDenied := httptest.NewRecorder()
	srv.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized Google domain, got %d", recDenied.Code)
	}

	// Authorized domain -> mints signed karon_session cookie & authenticates /api/v1/overview
	mockUserEmail = "alice@example.org"
	reqOK := httptest.NewRequest(http.MethodGet, "/auth/google/callback?state="+stateCookie.Value+"&code=abc", nil)
	reqOK.AddCookie(stateCookie)
	recOK := httptest.NewRecorder()
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusFound {
		t.Fatalf("expected 302 after valid Google callback, got %d: %s", recOK.Code, recOK.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range recOK.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("missing signed session cookie after Google login")
	}

	reqAuthed := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	reqAuthed.AddCookie(sessionCookie)
	recAuthed := httptest.NewRecorder()
	srv.ServeHTTP(recAuthed, reqAuthed)
	if recAuthed.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/overview with valid Google session cookie, got %d", recAuthed.Code)
	}

	// Logout clears session cookie
	recOut := httptest.NewRecorder()
	srv.ServeHTTP(recOut, httptest.NewRequest(http.MethodPost, "/auth/logout", nil))
	if recOut.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", recOut.Code)
	}
}

func TestDriftTimelineDetectionBetweenSweeps(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	// Sweep 1 (baseline -> should create 0 false drift events)
	snap1 := &model.Snapshot{
		AgentID:     "drift-agent",
		CollectedAt: time.Now().UTC().Add(-10 * time.Minute),
		App:         model.AppMeta{Name: "billing-api", Environment: "prod", Team: "finance"},
		Host:        model.HostInfo{Hostname: "vm-bill-01", MachineID: "m-bill-01", OS: "linux", Platform: "vmware"},
		Processes: []model.ProcessInfo{
			{PID: 100, Name: "java", Runtime: "java", RuntimeVersion: "17.0.9", ServedDir: "/opt/billing"},
		},
		SBOM: model.CycloneDXBOM{
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "spring-core", Version: "6.1.0", PURL: "pkg:maven/org.springframework/spring-core@6.1.0"},
			},
		},
	}
	if _, err := store.IngestSnapshot(ctx, snap1); err != nil {
		t.Fatal(err)
	}
	ev0, _ := store.ListChangeEvents(ctx, "", "", 50)
	if len(ev0) != 0 {
		t.Fatalf("expected 0 drift events on baseline host sweep, got %d", len(ev0))
	}

	// Sweep 2: upgrade Java 17.0.9 -> 21.0.5, spawn shadow php 7.4, add new library
	snap2 := *snap1
	snap2.CollectedAt = time.Now().UTC()
	snap2.Processes = []model.ProcessInfo{
		{PID: 105, Name: "java", Runtime: "java", RuntimeVersion: "21.0.5", ServedDir: "/opt/billing"},
		{PID: 208, Name: "php-fpm", Runtime: "php", RuntimeVersion: "7.4.33", ServedDir: "/var/www/rogue", IsUnmapped: true},
	}
	snap2.SBOM = model.CycloneDXBOM{
		Components: []model.CycloneDXComponent{
			{Type: "library", Name: "spring-core", Version: "6.1.0", PURL: "pkg:maven/org.springframework/spring-core@6.1.0"},
			{Type: "library", Name: "jackson-databind", Version: "2.17.0", PURL: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0"},
		},
	}
	if _, err := store.IngestSnapshot(ctx, &snap2); err != nil {
		t.Fatal(err)
	}

	events, err := store.ListChangeEvents(ctx, "", "", 50)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]bool{}
	for _, e := range events {
		types[e.EventType] = true
	}
	for _, want := range []string{"runtime_changed", "shadow_detected", "sbom_changed"} {
		if !types[want] {
			t.Errorf("expected drift event %q in %+v", want, events)
		}
	}
}

func TestEPSSReachabilityAndComplianceEvidencePacks(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatal(err)
	}

	// Test FIRST.org EPSS client via in-memory mock
	mockEPSSClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"data":[{"cve":"CVE-2024-34351","epss":"0.612","percentile":"0.985"}]}`)),
			}, nil
		}),
	}
	scores, err := store.EPSS().FetchBatch(ctx, mockEPSSClient, []string{"CVE-2024-34351"})
	if err != nil || scores["CVE-2024-34351"].Score < 0.6 {
		t.Fatalf("unexpected EPSS fetch: %+v err=%v", scores, err)
	}
	if err := store.UpdateEPSSScores(ctx, scores); err != nil {
		t.Fatal(err)
	}

	// Verify EXPLOITABLE filter + reachability labels + TLS certificates + Compliance API
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	recExp := httptest.NewRecorder()
	srv.ServeHTTP(recExp, httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?severity=EXPLOITABLE", nil))
	if recExp.Code != http.StatusOK {
		t.Fatalf("GET EXPLOITABLE vulns returned %d", recExp.Code)
	}
	var expVulns []VulnerabilitySummary
	_ = json.Unmarshal(recExp.Body.Bytes(), &expVulns)
	if len(expVulns) < 4 {
		t.Fatalf("expected >=4 exploitable CVEs (KEVs + high EPSS), got %d", len(expVulns))
	}
	for _, v := range expVulns {
		if !v.IsKEV && v.EPSSScore < 0.10 {
			t.Errorf("non-exploitable CVE leaked into EXPLOITABLE filter: %s (kev=%v epss=%f)", v.ID, v.IsKEV, v.EPSSScore)
		}
		if v.Reachability == "" {
			t.Errorf("expected non-empty Reachability on %s", v.ID)
		}
	}

	// Verify TLS certificates endpoint
	recCerts := httptest.NewRecorder()
	srv.ServeHTTP(recCerts, httptest.NewRequest(http.MethodGet, "/api/v1/certificates", nil))
	if recCerts.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/certificates returned %d", recCerts.Code)
	}
	var certs []TLSCertView
	_ = json.Unmarshal(recCerts.Body.Bytes(), &certs)
	if len(certs) < 2 || !certs[0].IsExpired {
		t.Fatalf("expected expired cert sorted first, got %+v", certs)
	}

	// Verify all 4 compliance frameworks return tamper-evident SHA-256 evidence packs
	for _, fw := range []string{"dora", "pci-dss", "iso27001", "nis2"} {
		recComp := httptest.NewRecorder()
		srv.ServeHTTP(recComp, httptest.NewRequest(http.MethodGet, "/api/v1/compliance?framework="+fw, nil))
		if recComp.Code != http.StatusOK {
			t.Fatalf("GET compliance %s returned %d", fw, recComp.Code)
		}
		var rep ComplianceReport
		if err := json.Unmarshal(recComp.Body.Bytes(), &rep); err != nil {
			t.Fatalf("decode compliance %s: %v", fw, err)
		}
		if len(rep.SHA256Digest) != 64 || len(rep.Controls) != 6 || !strings.Contains(rep.MarkdownReport, rep.SHA256Digest) {
			t.Fatalf("invalid compliance report for %s: digest=%q controls=%d", fw, rep.SHA256Digest, len(rep.Controls))
		}
	}
}
