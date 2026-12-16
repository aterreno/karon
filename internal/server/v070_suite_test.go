package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestServiceTopologyAndAttackPaths(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/topology", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/topology returned %d: %s", rec.Code, rec.Body.String())
	}
	var topo ServiceTopologyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &topo); err != nil {
		t.Fatal(err)
	}
	if topo.TotalEdges < 6 || topo.DatastoreCount < 3 || len(topo.AttackPaths) < 2 {
		t.Fatalf("expected rich live topology & attack paths, got edges=%d datastores=%d paths=%d",
			topo.TotalEdges, topo.DatastoreCount, len(topo.AttackPaths))
	}
	foundERPPath := false
	for _, ap := range topo.AttackPaths {
		if strings.Contains(ap.Summary, "warehouse-erp-legacy") && ap.Severity == "CRITICAL" {
			foundERPPath = true
		}
	}
	if !foundERPPath {
		t.Fatalf("expected CRITICAL attack path starting from warehouse-erp-legacy, got %+v", topo.AttackPaths)
	}
}

func TestPostureSummaryAndVEXSuppressionWorkflow(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// 1. Posture summary lists critical JDWP debugger, unencrypted Redis, root PHP, secret-in-cmdline
	recPost := httptest.NewRecorder()
	srv.ServeHTTP(recPost, httptest.NewRequest(http.MethodGet, "/api/v1/posture", nil))
	var post PostureSummaryResponse
	_ = json.Unmarshal(recPost.Body.Bytes(), &post)
	if post.TotalFindings < 4 || post.SeverityCounts["CRITICAL"] < 2 {
		t.Fatalf("expected >=4 posture findings (>=2 CRITICAL), got %+v", post)
	}

	// 2. Risk acceptance without expires_at must fail validation (400)
	badVEX := `{"cve_id":"CVE-2023-44487","app_id":"order-fulfilment-api::prod","status":"risk_accepted","justification":"inline_mitigations_already_exist"}`
	recBad := httptest.NewRecorder()
	srv.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(badVEX)))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when risk_accepted omits expires_at, got %d", recBad.Code)
	}

	// 3. Valid risk acceptance suppresses KEV CVE-2023-44487 on order-fulfilment-api::prod in Policy Gate!
	future := time.Now().UTC().Add(30 * 24 * time.Hour).Format("2006-01-02")
	goodVEX := `{"cve_id":"CVE-2023-44487","app_id":"order-fulfilment-api::prod","status":"risk_accepted","justification":"inline_mitigations_already_exist","impact_statement":"WAF rate-limits HTTP/2 RST_STREAM","expires_at":"` + future + `"}`
	recSave := httptest.NewRecorder()
	srv.ServeHTTP(recSave, httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(goodVEX)))
	if recSave.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/vex failed (%d): %s", recSave.Code, recSave.Body.String())
	}
	var saved VEXStatement
	_ = json.Unmarshal(recSave.Body.Bytes(), &saved)

	recPol := httptest.NewRecorder()
	srv.ServeHTTP(recPol, httptest.NewRequest(http.MethodGet, "/api/v1/policies/evaluate?app_id=order-fulfilment-api::prod&fail_on=critical", nil))
	var pol PolicyEvaluationReport
	_ = json.Unmarshal(recPol.Body.Bytes(), &pol)
	if pol.OverallStatus != "PASS" {
		t.Fatalf("expected VEX risk_accepted to make order-fulfilment-api PASS critical policy gate, got %+v", pol)
	}

	// 4. OpenVEX v0.2.0 export
	recOV := httptest.NewRecorder()
	srv.ServeHTTP(recOV, httptest.NewRequest(http.MethodGet, "/api/v1/vex?format=openvex", nil))
	var ovDoc OpenVEXDocument
	_ = json.Unmarshal(recOV.Body.Bytes(), &ovDoc)
	if ovDoc.Context != "https://openvex.dev/ns/v0.2.0" || len(ovDoc.Statements) < 3 {
		t.Fatalf("unexpected OpenVEX export: %+v", ovDoc)
	}

	// 5. Delete VEX statement -> KEV policy gate fails again
	recDel := httptest.NewRecorder()
	srv.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "/api/v1/vex/"+strconv.FormatInt(saved.ID, 10), nil))
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/vex returned %d", recDel.Code)
	}
	recPol2 := httptest.NewRecorder()
	srv.ServeHTTP(recPol2, httptest.NewRequest(http.MethodGet, "/api/v1/policies/evaluate?app_id=order-fulfilment-api::prod&fail_on=critical", nil))
	var pol2 PolicyEvaluationReport
	_ = json.Unmarshal(recPol2.Body.Bytes(), &pol2)
	if pol2.OverallStatus != "FAIL" {
		t.Fatalf("expected order-fulfilment-api to FAIL again after VEX deleted, got %+v", pol2)
	}
}

func TestRBACDemoPreviewAndYAMLConfig(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// 1. Demo team scoping restricts apps to fulfilment-eng only and blocks supply-chain app with 403
	reqApps := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	reqApps.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recApps := httptest.NewRecorder()
	srv.ServeHTTP(recApps, reqApps)
	var scopedApps []AppSummary
	_ = json.Unmarshal(recApps.Body.Bytes(), &scopedApps)
	if len(scopedApps) == 0 {
		t.Fatal("expected fulfilment-eng apps visible")
	}
	for _, a := range scopedApps {
		if a.Team != "fulfilment-eng" {
			t.Fatalf("RBAC leak: saw app %s owned by %q under team:fulfilment-eng", a.Name, a.Team)
		}
	}

	reqDenied := httptest.NewRequest(http.MethodGet, "/api/v1/apps/warehouse-erp-legacy::prod", nil)
	reqDenied.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recDenied := httptest.NewRecorder()
	srv.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-team app access, got %d", recDenied.Code)
	}

	// 2. security_auditor role cannot write VEX (403)
	reqAudit := httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(`{"cve_id":"CVE-2021-44228","app_id":"warehouse-erp-legacy::prod","status":"in_triage"}`))
	reqAudit.Header.Set("X-Karon-Demo-Role", "security_auditor")
	recAudit := httptest.NewRecorder()
	srv.ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only security_auditor VEX write, got %d", recAudit.Code)
	}

	// 3. YAML RBAC config resolution for Google SSO
	tmpDir := t.TempDir()
	rbacPath := filepath.Join(tmpDir, "rbac.yaml")
	_ = os.WriteFile(rbacPath, []byte(`default_role: security_auditor
rules:
  - email: ciso@example.org
    role: admin
  - email: dev@example.org
    role: team_member
    teams: ["fulfilment-eng"]
`), 0o600)
	engine := LoadRBAC(rbacPath)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil)
	acc := engine.Resolve(req, &SessionUser{Email: "dev@example.org", Domain: "example.org"}, true)
	if acc.Role != "team_member" || !acc.CanAccessTeam("fulfilment-eng") || acc.CanAccessTeam("supply-chain") {
		t.Fatalf("unexpected SSO RBAC resolution: %+v", acc)
	}
}

func TestSlackDigestServiceNowBriefingAndPreDeployCIGate(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}

	var receivedSlack []byte
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			receivedSlack = buf.Bytes()
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: http.Header{}}, nil
		}),
	}

	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// 1. Slack Weekly Digest live delivery via in-memory transport + GET preview endpoint
	resSlack, err := store.SendSlackDigestWithClient(context.Background(), "https://hooks.slack.test/services/T/B/X", mockClient)
	if err != nil || !resSlack.Sent {
		t.Fatalf("SendSlackDigestWithClient failed: %+v (err=%v)", resSlack, err)
	}
	if !strings.Contains(string(receivedSlack), "Karon Weekly Runtime") {
		t.Fatalf("mock Slack webhook did not receive Block Kit digest: %s", string(receivedSlack))
	}
	recSlack := httptest.NewRecorder()
	srv.ServeHTTP(recSlack, httptest.NewRequest(http.MethodGet, "/api/v1/integrations/slack/digest", nil))
	if recSlack.Code != http.StatusOK || !strings.Contains(recSlack.Body.String(), "slack_payload") {
		t.Fatalf("GET slack digest failed (%d): %s", recSlack.Code, recSlack.Body.String())
	}

	// 2. ServiceNow CMDB & Security Incident preview
	recSN := httptest.NewRecorder()
	srv.ServeHTTP(recSN, httptest.NewRequest(http.MethodGet, "/api/v1/integrations/servicenow/preview", nil))
	var sn ServiceNowPreviewResponse
	_ = json.Unmarshal(recSN.Body.Bytes(), &sn)
	if len(sn.CMDBRecords) < 15 || len(sn.Incidents) < 3 {
		t.Fatalf("expected ServiceNow CMDB & Incident payloads, got cmdb=%d inc=%d", len(sn.CMDBRecords), len(sn.Incidents))
	}

	// 3. CTO/CISO Boardroom Briefing HTML
	recBrief := httptest.NewRecorder()
	srv.ServeHTTP(recBrief, httptest.NewRequest(http.MethodGet, "/api/v1/briefing?format=html", nil))
	if recBrief.Code != http.StatusOK || !strings.Contains(recBrief.Body.String(), "Print / Save as PDF") {
		t.Fatalf("unexpected boardroom briefing HTML (%d)", recBrief.Code)
	}

	// 4. Pre-Deploy CI Image Gate (FAIL on AGPL candidate, PASS on clean MIT candidate)
	badCand := model.Snapshot{
		App: model.AppMeta{Name: "new-billing-svc", Environment: "prod"},
		SBOM: model.CycloneDXBOM{
			Components: []model.CycloneDXComponent{
				{Name: "agpl-pdf", Version: "1.0", PURL: "pkg:npm/agpl-pdf@1.0", Licenses: model.MakeLicenseChoices("AGPL-3.0-only")},
			},
		},
	}
	rawBad, _ := json.Marshal(badCand)
	recGateFail := httptest.NewRecorder()
	srv.ServeHTTP(recGateFail, httptest.NewRequest(http.MethodPost, "/api/v1/policies/evaluate-snapshot?fail_on=high", bytes.NewReader(rawBad)))
	var gateFail PolicyEvaluationReport
	_ = json.Unmarshal(recGateFail.Body.Bytes(), &gateFail)
	if gateFail.OverallStatus != "FAIL" {
		t.Fatalf("expected CI image gate to FAIL on AGPL dependency, got %+v", gateFail)
	}

	cleanCand := model.Snapshot{
		App: model.AppMeta{Name: "clean-svc", Environment: "prod"},
		SBOM: model.CycloneDXBOM{
			Components: []model.CycloneDXComponent{
				{Name: "express", Version: "4.21.0", PURL: "pkg:npm/express@4.21.0", Licenses: model.MakeLicenseChoices("MIT")},
			},
		},
	}
	rawClean, _ := json.Marshal(cleanCand)
	recGatePass := httptest.NewRecorder()
	srv.ServeHTTP(recGatePass, httptest.NewRequest(http.MethodPost, "/api/v1/policies/evaluate-snapshot?fail_on=high", bytes.NewReader(rawClean)))
	var gatePass PolicyEvaluationReport
	_ = json.Unmarshal(recGatePass.Body.Bytes(), &gatePass)
	if gatePass.OverallStatus != "PASS" {
		t.Fatalf("expected CI image gate to PASS on clean MIT candidate, got %+v", gatePass)
	}
}
