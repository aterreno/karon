package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

func TestV110Wave1SecurityHardeningRegressions(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	// 1. Fail-fast strict loaders reject missing/corrupt RBAC & policy files
	if _, err := LoadRBACStrict("/nonexistent/rbac.yaml"); err == nil {
		t.Fatal("LoadRBACStrict must fail on missing file")
	}
	if _, _, err := LoadPolicyRulesStrict("/nonexistent/policies.yaml"); err == nil {
		t.Fatal("LoadPolicyRulesStrict must fail on missing file")
	}

	// 2. Auth bypass fixed on POST /api/v1/policies/evaluate-snapshot when only ReadAPIKey or SSO is configured
	auth := NewAuthManager(GoogleAuthConfig{
		ClientID:      "cid",
		ClientSecret:  "csec",
		SessionSecret: "v110-test-secret",
	})
	srvSec := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth:       auth,
		ReadAPIKey: "ro-secret-key",
	})
	defer srvSec.Close()

	unauthEval := httptest.NewRecorder()
	srvSec.ServeHTTP(unauthEval, httptest.NewRequest(http.MethodPost, "/api/v1/policies/evaluate-snapshot", strings.NewReader(`{}`)))
	if unauthEval.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated evaluate-snapshot when SSO/ReadAPIKey enabled, got %d", unauthEval.Code)
	}

	// 3. ReadAPIKey bearer token gets read-only security_auditor (CAN read /metrics & /audit, CANNOT write VEX or sync)
	reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqMetrics.Header.Set("Authorization", "Bearer ro-secret-key")
	recMetrics := httptest.NewRecorder()
	srvSec.ServeHTTP(recMetrics, reqMetrics)
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("ReadAPIKey GET /metrics expected 200, got %d", recMetrics.Code)
	}

	reqVEXWrite := httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(`{"cve_id":"CVE-2021-44228","app_id":"order-fulfilment-api::prod","status":"not_affected"}`))
	reqVEXWrite.Header.Set("Authorization", "Bearer ro-secret-key")
	recVEXWrite := httptest.NewRecorder()
	srvSec.ServeHTTP(recVEXWrite, reqVEXWrite)
	if recVEXWrite.Code != http.StatusForbidden {
		t.Fatalf("ReadAPIKey POST /api/v1/vex expected 403, got %d: %s", recVEXWrite.Code, recVEXWrite.Body.String())
	}

	// /api/v1/auth/me MUST NOT leak available_teams when ReadAPIKey is configured even without SSO
	srvReadOnly := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{ReadAPIKey: "ro-only"})
	defer srvReadOnly.Close()
	meRec := httptest.NewRecorder()
	srvReadOnly.ServeHTTP(meRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil))
	var meSt AuthStatus
	_ = json.Unmarshal(meRec.Body.Bytes(), &meSt)
	if len(meSt.AvailableTeams) != 0 {
		t.Fatalf("unauthenticated /api/v1/auth/me must not expose available_teams when ReadAPIKey is set: %+v", meSt.AvailableTeams)
	}

	// 4. VEX fail-closed on non-existent app_id for team_member + SSO author anti-spoofing
	srvDemo := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth: NewAuthManager(GoogleAuthConfig{DemoMode: true}),
	})
	defer srvDemo.Close()

	vexGhost := httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(`{"cve_id":"CVE-2021-44228","app_id":"future-other-team-app::prod","status":"not_affected"}`))
	vexGhost.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recGhost := httptest.NewRecorder()
	srvDemo.ServeHTTP(recGhost, vexGhost)
	if recGhost.Code != http.StatusNotFound {
		t.Fatalf("expected 404 fail-closed on VEX for nonexistent app_id, got %d: %s", recGhost.Code, recGhost.Body.String())
	}

	// SSO author spoofing blocked
	ssoTok := auth.signSessionToken(SessionUser{Email: "dev@example.org", Name: "Dev", Exp: time.Now().Add(time.Hour).Unix()})
	spoofVEX := httptest.NewRequest(http.MethodPost, "https://karon.internal/api/v1/vex", strings.NewReader(`{"cve_id":"CVE-2021-44228","app_id":"order-fulfilment-api::prod","status":"not_affected","author":"ciso@example.org"}`))
	spoofVEX.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ssoTok})
	spoofVEX.Header.Set("Origin", "https://karon.internal")
	spoofVEX.Header.Set("Sec-Fetch-Site", "same-origin")
	recSpoof := httptest.NewRecorder()
	srvSec.ServeHTTP(recSpoof, spoofVEX)
	if recSpoof.Code != http.StatusOK {
		t.Fatalf("SSO VEX save failed: %d %s", recSpoof.Code, recSpoof.Body.String())
	}
	var savedVEX VEXStatement
	_ = json.Unmarshal(recSpoof.Body.Bytes(), &savedVEX)
	if savedVEX.Author != "dev@example.org" {
		t.Fatalf("expected SSO author overwrite to dev@example.org, got %q", savedVEX.Author)
	}

	// 5. Team-scoped Licenses KPI (fixed license_id column!) MUST return TotalComponents > 0
	reqLic := httptest.NewRequest(http.MethodGet, "/api/v1/licenses", nil)
	reqLic.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recLic := httptest.NewRecorder()
	srvDemo.ServeHTTP(recLic, reqLic)
	var licTeam LicenseSummaryResponse
	_ = json.Unmarshal(recLic.Body.Bytes(), &licTeam)
	if licTeam.TotalComponents == 0 {
		t.Fatalf("expected team-scoped licenses total_components > 0, got 0")
	}

	// 6. Team-scoped GlobalSearch MUST return matching CVE hits for the owning team AND hide other teams' CVEs!
	reqSearchOther := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=CVE-2021-44228", nil)
	reqSearchOther.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recSearchOther := httptest.NewRecorder()
	srvDemo.ServeHTTP(recSearchOther, reqSearchOther)
	var searchOther GlobalSearchResponse
	_ = json.Unmarshal(recSearchOther.Body.Bytes(), &searchOther)
	if len(searchOther.Hits) != 0 {
		t.Fatalf("expected 0 hits for supply-chain CVE when searched by fulfilment-eng, got: %+v", searchOther.Hits)
	}

	reqSearchOwn := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=CVE-2021-44228", nil)
	reqSearchOwn.Header.Set("X-Karon-Demo-Role", "team:supply-chain")
	recSearchOwn := httptest.NewRecorder()
	srvDemo.ServeHTTP(recSearchOwn, reqSearchOwn)
	var searchOwn GlobalSearchResponse
	_ = json.Unmarshal(recSearchOwn.Body.Bytes(), &searchOwn)
	foundVulnHit := false
	for _, h := range searchOwn.Hits {
		if h.Category == "vulnerability" && h.ID == "CVE-2021-44228" {
			foundVulnHit = true
		}
	}
	if !foundVulnHit {
		t.Fatalf("expected supply-chain GlobalSearch for CVE-2021-44228 to return vulnerability hit, got: %+v", searchOwn.Hits)
	}

	// 7. Posture severity filter preserves sibling KPI counts
	reqPosture := httptest.NewRequest(http.MethodGet, "/api/v1/posture?severity=CRITICAL", nil)
	recPosture := httptest.NewRecorder()
	srvDemo.ServeHTTP(recPosture, reqPosture)
	var postureResp PostureSummaryResponse
	_ = json.Unmarshal(recPosture.Body.Bytes(), &postureResp)
	if postureResp.SeverityCounts["HIGH"] == 0 && postureResp.SeverityCounts["MEDIUM"] == 0 {
		t.Fatalf("expected sibling severity KPI counts preserved when filtering posture by CRITICAL, got: %+v", postureResp.SeverityCounts)
	}

	// 8. Renovate preset uses Cache-Control: private, no-store
	reqPreset := httptest.NewRequest(http.MethodGet, "/api/v1/renovate-preset.json", nil)
	recPreset := httptest.NewRecorder()
	srvDemo.ServeHTTP(recPreset, reqPreset)
	if !strings.Contains(recPreset.Header().Get("Cache-Control"), "private") {
		t.Fatalf("expected private Cache-Control on renovate-preset.json, got %q", recPreset.Header().Get("Cache-Control"))
	}

	// 9. CSV formula injection neutralization
	if got := sanitizeCSVCell("=cmd|' /C calc'!A0"); !strings.HasPrefix(got, "'=") {
		t.Fatalf("expected leading single-quote neutralization, got %q", got)
	}
	if got := sanitizeCSVCell("+1+1"); !strings.HasPrefix(got, "'+") {
		t.Fatalf("expected + formula neutralization, got %q", got)
	}
	if got := sanitizeCSVCell("normal-app"); got != "normal-app" {
		t.Fatalf("unexpected mutation on safe cell: %q", got)
	}

	// 10. CSRF strictness: block same-site, do not bypass on corsOrigin=*, block missing Origin+Sec-Fetch-Site
	rSameSite := httptest.NewRequest(http.MethodPost, "https://karon.internal/api/v1/vex", nil)
	rSameSite.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ssoTok})
	rSameSite.Header.Set("Sec-Fetch-Site", "same-site")
	if verifyMutationCSRF(rSameSite, "*") == nil {
		t.Fatal("expected verifyMutationCSRF to block Sec-Fetch-Site: same-site")
	}
	rWildcard := httptest.NewRequest(http.MethodPost, "https://karon.internal/api/v1/vex", nil)
	rWildcard.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ssoTok})
	rWildcard.Header.Set("Origin", "https://evil.example")
	if verifyMutationCSRF(rWildcard, "*") == nil {
		t.Fatal("expected verifyMutationCSRF to block cross-origin even when corsOrigin=*")
	}
	rMissing := httptest.NewRequest(http.MethodPost, "https://karon.internal/api/v1/vex", nil)
	rMissing.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ssoTok})
	if verifyMutationCSRF(rMissing, "") == nil {
		t.Fatal("expected verifyMutationCSRF to reject cookie mutation missing Origin/Sec-Fetch-Site/Referer")
	}

	// 11. X-Forwarded-For spoofing ignored from public peer IP, honored only from trusted reverse proxy
	rPublic := httptest.NewRequest(http.MethodGet, "/", nil)
	rPublic.RemoteAddr = "198.51.100.77:54321"
	rPublic.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := requestSourceIP(rPublic); got != "198.51.100.77" {
		t.Fatalf("expected public peer IP 198.51.100.77 (ignoring spoofed XFF), got %q", got)
	}
	rProxy := httptest.NewRequest(http.MethodGet, "/", nil)
	rProxy.RemoteAddr = "127.0.0.1:54321"
	rProxy.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := requestSourceIP(rProxy); got != "203.0.113.9" {
		t.Fatalf("expected proxy-forwarded client IP 203.0.113.9, got %q", got)
	}

	// 12. AlertNotifier retries after transient HTTP 500 instead of permanently dropping alerts
	attempts := 0
	notifier := NewAlertNotifier("https://hooks.slack.example/test")
	notifier.httpClient = &http.Client{
		Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			code := http.StatusOK
			if attempts == 1 {
				code = http.StatusInternalServerError
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewBufferString("ok")), Header: http.Header{}}, nil
		}),
	}
	vulns := []VulnerabilitySummary{{ID: "CVE-2099-0001", Severity: "CRITICAL", IsKEV: true}}
	if _, err := notifier.NotifyNewCriticalOrKEV(ctx, vulns); err == nil {
		t.Fatal("expected 1st attempt HTTP 500 to return error")
	}
	if sent, err := notifier.NotifyNewCriticalOrKEV(ctx, vulns); err != nil || sent != 1 {
		t.Fatalf("expected 2nd attempt to retry and deliver 1 finding, got sent=%d err=%v", sent, err)
	}

	// 13. OutboundConns snapshot bound enforced
	bigSnap := &model.Snapshot{
		Processes: []model.ProcessInfo{{
			Name:          "flood",
			OutboundConns: make([]model.OutboundConnection, maxOutboundConnsPerProcess+1),
		}},
	}
	if err := validateSnapshotBounds(bigSnap); err == nil {
		t.Fatal("expected validateSnapshotBounds to reject excessive OutboundConns")
	}

	// 14. License GPL+CLASSPATH exception no longer misclassified as high risk
	if cls := ClassifyLicenseRisk("GPL-2.0 WITH Classpath-exception-2.0"); cls.Risk == "high" {
		t.Fatalf("expected GPL-2.0 WITH Classpath-exception-2.0 not to be high risk, got %+v", cls)
	}
}
