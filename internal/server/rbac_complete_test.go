package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRBACCompleteIsolationAcrossAllEndpointsAndMCP(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth: NewAuthManager(GoogleAuthConfig{DemoMode: true}),
	})
	defer srv.Close()

	doReq := func(method, path, demoRole, body string) *httptest.ResponseRecorder {
		var rBody *bytes.Buffer
		if body != "" {
			rBody = bytes.NewBufferString(body)
		} else {
			rBody = bytes.NewBuffer(nil)
		}
		req := httptest.NewRequest(method, path, rBody)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if demoRole != "" {
			req.Header.Set("X-Karon-Demo-Role", demoRole)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. /api/v1/auth/me exposes available_teams in open/demo mode & accurate permission flags
	authAdmin := doReq(http.MethodGet, "/api/v1/auth/me", "", "")
	var stAdmin AuthStatus
	if err := json.Unmarshal(authAdmin.Body.Bytes(), &stAdmin); err != nil {
		t.Fatalf("decode admin auth/me: %v", err)
	}
	if stAdmin.Role != "admin" || !stAdmin.CanAdmin || !stAdmin.CanWriteVEX || len(stAdmin.AvailableTeams) < 2 {
		t.Fatalf("unexpected admin AuthStatus: %+v", stAdmin)
	}

	authAuditor := doReq(http.MethodGet, "/api/v1/auth/me", "security_auditor", "")
	var stAuditor AuthStatus
	_ = json.Unmarshal(authAuditor.Body.Bytes(), &stAuditor)
	if stAuditor.Role != "security_auditor" || stAuditor.CanAdmin || stAuditor.CanWriteVEX || !stAuditor.IsDemoOverride {
		t.Fatalf("unexpected security_auditor AuthStatus: %+v", stAuditor)
	}

	// 2. security_auditor is STRICTLY READ-ONLY across ALL admin & VEX mutation endpoints
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/vulnerabilities/sync", ""},
		{http.MethodPost, "/api/v1/integrations/slack/digest", ""},
		{http.MethodPost, "/api/v1/integrations/servicenow/sync", ""},
		{http.MethodPost, "/api/v1/integrations/dx/sync", ""},
		{http.MethodPost, "/api/v1/vex", `{"cve_id":"CVE-2021-44228","app_id":"order-fulfilment-api::prod","status":"not_affected"}`},
		{http.MethodDelete, "/api/v1/vex/1", ""},
	} {
		rec := doReq(tc.method, tc.path, "security_auditor", tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("security_auditor %s %s expected 403, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// security_auditor CAN still read audit log
	if rec := doReq(http.MethodGet, "/api/v1/audit", "security_auditor", ""); rec.Code != http.StatusOK {
		t.Fatalf("security_auditor GET /api/v1/audit expected 200, got %d", rec.Code)
	}

	// 3. Compare admin full estate vs strictly scoped team:fulfilment-eng across EVERY endpoint
	teamRole := "team:fulfilment-eng"
	var ovAdmin, ovTeam OverviewResponse
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/overview", "", "").Body.Bytes(), &ovAdmin)
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/overview", teamRole, "").Body.Bytes(), &ovTeam)
	if ovTeam.TotalApps == 0 || ovTeam.TotalApps >= ovAdmin.TotalApps {
		t.Fatalf("expected team overview total_apps in (0, %d), got %d", ovAdmin.TotalApps, ovTeam.TotalApps)
	}
	if ovTeam.TotalHosts == 0 || ovTeam.TotalHosts >= ovAdmin.TotalHosts {
		t.Fatalf("expected team overview total_hosts in (0, %d), got %d", ovAdmin.TotalHosts, ovTeam.TotalHosts)
	}
	for _, top := range ovTeam.TopVulnerableApps {
		if !strings.EqualFold(top.Team, "fulfilment-eng") {
			t.Fatalf("overview leaked non-team app: %+v", top)
		}
	}

	// Runtimes
	var rts []RuntimeMatrixRow
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/runtimes", teamRole, "").Body.Bytes(), &rts)
	if len(rts) == 0 {
		t.Fatal("expected at least 1 runtime for fulfilment-eng")
	}
	for _, r := range rts {
		for _, p := range r.Processes {
			if !strings.EqualFold(p.Team, "fulfilment-eng") {
				t.Fatalf("runtimes leaked process from team %q", p.Team)
			}
		}
	}

	// Legacy Radar
	var legacy []ProcessView
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/legacy", teamRole, "").Body.Bytes(), &legacy)
	for _, p := range legacy {
		if !strings.EqualFold(p.Team, "fulfilment-eng") {
			t.Fatalf("legacy radar leaked process from team %q", p.Team)
		}
	}

	// Hosts
	var hostsAdmin, hostsTeam []HostSummary
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/hosts", "", "").Body.Bytes(), &hostsAdmin)
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/hosts", teamRole, "").Body.Bytes(), &hostsTeam)
	if len(hostsTeam) == 0 || len(hostsTeam) >= len(hostsAdmin) {
		t.Fatalf("expected team hosts in (0, %d), got %d", len(hostsAdmin), len(hostsTeam))
	}

	// Components (SBOM)
	var compsAdmin, compsTeam []ComponentView
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/components", "", "").Body.Bytes(), &compsAdmin)
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/components", teamRole, "").Body.Bytes(), &compsTeam)
	if len(compsTeam) == 0 || len(compsTeam) >= len(compsAdmin) {
		t.Fatalf("expected team components in (0, %d), got %d", len(compsAdmin), len(compsTeam))
	}
	var allowedApps []AppSummary
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/apps", teamRole, "").Body.Bytes(), &allowedApps)
	allowedAppIDs := map[string]bool{}
	for _, a := range allowedApps {
		allowedAppIDs[a.ID] = true
	}
	for _, c := range compsTeam {
		if !allowedAppIDs[c.AppID] {
			t.Fatalf("components leaked component for app %q outside team scope", c.AppID)
		}
	}

	// Scorecards
	var scTeam ScorecardsResponse
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/scorecards", teamRole, "").Body.Bytes(), &scTeam)
	if len(scTeam.Teams) != 1 || !strings.EqualFold(scTeam.Teams[0].Team, "fulfilment-eng") {
		t.Fatalf("scorecards leaked other teams: %+v", scTeam.Teams)
	}
	for _, e := range scTeam.DXCatalogPreview {
		if !strings.EqualFold(e.OwnerTeam, "fulfilment-eng") {
			t.Fatalf("DX preview leaked entity from team %q", e.OwnerTeam)
		}
	}

	// Policies
	var polTeam PolicyEvaluationReport
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/policies/evaluate", teamRole, "").Body.Bytes(), &polTeam)
	for _, r := range polTeam.Results {
		for _, v := range r.Violations {
			if !strings.EqualFold(v.Team, "fulfilment-eng") {
				t.Fatalf("policies leaked violation from team %q", v.Team)
			}
		}
	}

	// Topology
	var topoTeam ServiceTopologyResponse
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/topology", teamRole, "").Body.Bytes(), &topoTeam)
	for _, n := range topoTeam.Nodes {
		if n.Kind == "app" && !strings.EqualFold(n.Team, "fulfilment-eng") {
			t.Fatalf("topology leaked app node from team %q: %+v", n.Team, n)
		}
	}

	// Licenses (counts must be scoped, not org-wide!)
	var licAdmin, licTeam LicenseSummaryResponse
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/licenses", "", "").Body.Bytes(), &licAdmin)
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/licenses", teamRole, "").Body.Bytes(), &licTeam)
	if licTeam.TotalComponents >= licAdmin.TotalComponents {
		t.Fatalf("expected team license total_components < admin (%d), got %d", licAdmin.TotalComponents, licTeam.TotalComponents)
	}
	for _, f := range licTeam.Findings {
		if !strings.EqualFold(f.Team, "fulfilment-eng") {
			t.Fatalf("licenses leaked finding from team %q", f.Team)
		}
	}

	// Certificates & Changes
	var certsTeam []TLSCertView
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/certificates", teamRole, "").Body.Bytes(), &certsTeam)
	for _, c := range certsTeam {
		if !allowedAppIDs[c.AppID] {
			t.Fatalf("certificates leaked cert for app %q", c.AppID)
		}
	}
	var changesTeam []ChangeEvent
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/changes", teamRole, "").Body.Bytes(), &changesTeam)
	for _, ch := range changesTeam {
		if !allowedAppIDs[ch.AppID] {
			t.Fatalf("changes leaked event for app %q", ch.AppID)
		}
	}

	// CSV export (via ?demo_role= query param just like <a href> downloads!)
	csvRec := doReq(http.MethodGet, "/api/v1/export/inventory.csv?demo_role="+teamRole, "", "")
	if csvRec.Code != http.StatusOK {
		t.Fatalf("CSV export status=%d", csvRec.Code)
	}
	csvBody := csvRec.Body.String()
	if strings.Contains(csvBody, "supply-chain") || strings.Contains(csvBody, "warehouse-erp-legacy") {
		t.Fatalf("CSV export leaked other team data: %s", csvBody)
	}
	if !strings.Contains(csvBody, "fulfilment-eng") {
		t.Fatalf("CSV export missing allowed team fulfilment-eng: %s", csvBody)
	}

	// ServiceNow preview & Slack digest scoped
	var snowTeam ServiceNowPreviewResponse
	_ = json.Unmarshal(doReq(http.MethodGet, "/api/v1/integrations/servicenow/preview", teamRole, "").Body.Bytes(), &snowTeam)
	for _, rec := range snowTeam.CMDBRecords {
		if grp, _ := rec["support_group"].(string); !strings.EqualFold(grp, "fulfilment-eng") {
			t.Fatalf("ServiceNow preview leaked CMDB record for team %q", grp)
		}
	}

	// Team member MUST be denied audit log and admin syncs
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/audit"},
		{http.MethodPost, "/api/v1/vulnerabilities/sync"},
		{http.MethodPost, "/api/v1/integrations/slack/digest"},
		{http.MethodPost, "/api/v1/integrations/servicenow/sync"},
		{http.MethodPost, "/api/v1/integrations/dx/sync"},
	} {
		rec := doReq(tc.method, tc.path, teamRole, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("team_member %s %s expected 403, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// MCP tools strictly enforce team scoping too!
	mcpSC := doReq(http.MethodPost, "/api/v1/mcp", teamRole, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"karon_get_team_scorecards","arguments":{}}}`)
	if strings.Contains(mcpSC.Body.String(), "supply-chain") {
		t.Fatalf("MCP karon_get_team_scorecards leaked supply-chain to fulfilment-eng: %s", mcpSC.Body.String())
	}

	// 4. Production SSO + YAML RBAC MUST ignore X-Karon-Demo-Role & NOT leak available_teams
	tmpDir := t.TempDir()
	rbacPath := filepath.Join(tmpDir, "rbac.yaml")
	_ = os.WriteFile(rbacPath, []byte("default_role: security_auditor\nrules:\n  - email: alice@example.org\n    role: team_member\n    teams: [fulfilment-eng]\n"), 0600)

	auth := NewAuthManager(GoogleAuthConfig{
		ClientID:      "cid",
		ClientSecret:  "csec",
		SessionSecret: "prod-rbac-secret",
	})
	aliceTok := auth.signSessionToken(SessionUser{
		Email:  "alice@example.org",
		Name:   "Alice",
		Domain: "example.org",
		Exp:    time.Now().Add(time.Hour).Unix(),
	})
	prodSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		Auth:     auth,
		RBACFile: rbacPath,
	})
	defer prodSrv.Close()

	// Alice tries to spoof X-Karon-Demo-Role: admin -> MUST be ignored!
	spoofReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	spoofReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: aliceTok})
	spoofReq.Header.Set("X-Karon-Demo-Role", "admin")
	spoofRec := httptest.NewRecorder()
	prodSrv.ServeHTTP(spoofRec, spoofReq)

	var prodSt AuthStatus
	_ = json.Unmarshal(spoofRec.Body.Bytes(), &prodSt)
	if prodSt.Role != "team_member" || prodSt.CanAdmin || len(prodSt.AllowedTeams) != 1 || prodSt.AllowedTeams[0] != "fulfilment-eng" {
		t.Fatalf("production SSO failed to ignore demo override: %+v", prodSt)
	}
	if len(prodSt.AvailableTeams) != 0 {
		t.Fatalf("production SSO must NOT expose available_teams enumeration: %+v", prodSt.AvailableTeams)
	}
}
