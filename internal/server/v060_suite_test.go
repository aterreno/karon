package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestLicenseRiskClassificationAndEndpoint(t *testing.T) {
	cases := []struct {
		lic  string
		want string
	}{
		{"MIT", "low"},
		{"Apache-2.0", "low"},
		{"BSD-3-Clause", "low"},
		{"MIT OR GPL-2.0-only", "low"},
		{"MIT AND AGPL-3.0-only", "high"},
		{"AGPL-3.0-only", "high"},
		{"BSL-1.1", "high"},
		{"SSPL-1.0", "high"},
		{"GPL-3.0-only", "high"},
		{"GPL-2.0-only WITH Classpath-exception-2.0", "low"},
		{"LGPL-2.1-only", "medium"},
		{"MPL-2.0", "medium"},
		{"", "unknown"},
	}
	for _, tc := range cases {
		got := ClassifyLicenseRisk(tc.lic)
		if got.Risk != tc.want {
			t.Errorf("ClassifyLicenseRisk(%q) = %q (%s), want %q", tc.lic, got.Risk, got.Reason, tc.want)
		}
	}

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
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/licenses?risk=high", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/licenses returned %d: %s", rec.Code, rec.Body.String())
	}
	var resp LicenseSummaryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.RiskCounts["high"] < 2 || len(resp.Findings) < 2 {
		t.Fatalf("expected >=2 high-risk license findings (AGPL + BSL), got counts=%+v findings=%+v", resp.RiskCounts, resp.Findings)
	}
	foundAGPL, foundBSL := false, false
	for _, f := range resp.Findings {
		if f.License == "AGPL-3.0-only" && f.AppName == "warehouse-erp-legacy" {
			foundAGPL = true
		}
		if f.License == "BSL-1.1" && f.AppName == "store-pos-gateway-iis" {
			foundBSL = true
		}
	}
	if !foundAGPL || !foundBSL {
		t.Fatalf("expected both AGPL-3.0-only and BSL-1.1 findings, got %+v", resp.Findings)
	}
}

func TestScorecardsTrendsDXPreviewAndBackstageYAML(t *testing.T) {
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
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scorecards", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/scorecards returned %d: %s", rec.Code, rec.Body.String())
	}
	var sc ScorecardsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.OrgGrade == "" || len(sc.Teams) < 5 {
		t.Fatalf("unexpected scorecards response: grade=%q teams=%d", sc.OrgGrade, len(sc.Teams))
	}
	if len(sc.Trends) < 15 {
		t.Fatalf("expected >=15 daily trend points (14 history + today), got %d", len(sc.Trends))
	}
	if sc.Trends[0].Date >= sc.Trends[len(sc.Trends)-1].Date {
		t.Fatalf("expected chronological ascending trends, got first=%s last=%s", sc.Trends[0].Date, sc.Trends[len(sc.Trends)-1].Date)
	}
	if len(sc.DXCatalogPreview) < 15 {
		t.Fatalf("expected >=15 DX catalog preview entities, got %d", len(sc.DXCatalogPreview))
	}
	foundRepoInDX := false
	for _, ent := range sc.DXCatalogPreview {
		if ent.Name == "order-fulfilment-api" && ent.Properties["karon_git_repo"] == "https://github.com/acme-enterprise/order-fulfilment-api" {
			foundRepoInDX = true
		}
	}
	if !foundRepoInDX {
		t.Fatalf("expected order-fulfilment-api Git repo in DX catalog preview")
	}

	// Backstage catalog-info.yaml export
	recYAML := httptest.NewRecorder()
	srv.ServeHTTP(recYAML, httptest.NewRequest(http.MethodGet, "/api/v1/apps/order-fulfilment-api::prod/backstage", nil))
	if recYAML.Code != http.StatusOK {
		t.Fatalf("GET backstage YAML returned %d: %s", recYAML.Code, recYAML.Body.String())
	}
	if !strings.Contains(recYAML.Header().Get("Content-Type"), "yaml") {
		t.Fatalf("expected yaml content-type, got %q", recYAML.Header().Get("Content-Type"))
	}
	body := recYAML.Body.String()
	for _, want := range []string{
		"apiVersion: backstage.io/v1alpha1",
		"kind: Component",
		"name: order-fulfilment-api",
		`backstage.io/source-location: "url:https://github.com/acme-enterprise/order-fulfilment-api"`,
		"owner: group:fulfilment-eng",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("backstage YAML missing %q:\n%s", want, body)
		}
	}

	rec404 := httptest.NewRecorder()
	srv.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/api/v1/apps/nonexistent::prod/backstage", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown app backstage YAML, got %d", rec404.Code)
	}
}

func TestRuntimePolicyEngineAndCustomYAML(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// 1. Default org-wide evaluation should FAIL on demo landscape
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/policies/evaluate?fail_on=high", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policies/evaluate returned %d: %s", rec.Code, rec.Body.String())
	}
	var rep PolicyEvaluationReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.OverallStatus != "FAIL" || rep.TotalRules != 8 || rep.TotalViolations == 0 {
		t.Fatalf("unexpected org policy report: %+v", rep)
	}

	// 2. Clean staging app (Node 22, MIT licenses, zero KEVs, Git provenance) should PASS all 8 rules
	recClean := httptest.NewRecorder()
	srv.ServeHTTP(recClean, httptest.NewRequest(http.MethodGet, "/api/v1/policies/evaluate?app_id=loyalty-bff-api::staging&fail_on=high", nil))
	var cleanRep PolicyEvaluationReport
	_ = json.Unmarshal(recClean.Body.Bytes(), &cleanRep)
	if cleanRep.OverallStatus != "PASS" || cleanRep.PassedRules != 8 {
		t.Fatalf("expected loyalty-bff-api::staging to PASS all 8 rules, got %+v", cleanRep)
	}
	// order-fulfilment-api::prod has HTTP/2 Rapid Reset KEV (CVE-2023-44487) and an unpinned container tag (:3.4.1),
	// so it passes 6/8 rules and fails no-kev-exposed (critical) + no-mutable-container-tags (high).
	recOrder := httptest.NewRecorder()
	srv.ServeHTTP(recOrder, httptest.NewRequest(http.MethodGet, "/api/v1/policies/evaluate?app_id=order-fulfilment-api::prod&fail_on=critical", nil))
	var orderRep PolicyEvaluationReport
	_ = json.Unmarshal(recOrder.Body.Bytes(), &orderRep)
	if orderRep.OverallStatus != "FAIL" || orderRep.PassedRules != 6 || orderRep.FailedRules != 2 {
		t.Fatalf("expected order-fulfilment-api to pass 6/8 and catch KEV + unpinned tag, got %+v", orderRep)
	}

	// 3. Custom YAML policy file
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "karon-policy.yaml")
	customYAML := `rules:
  - id: custom-no-high-lic
    name: Custom No Copyleft Policy
    severity: critical
    enabled: true
    type: no_high_risk_license
    environment: prod
    description: Block AGPL/BSL in production
`
	if err := os.WriteFile(policyPath, []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	customSrv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{PolicyFile: policyPath})
	recCustom := httptest.NewRecorder()
	customSrv.ServeHTTP(recCustom, httptest.NewRequest(http.MethodGet, "/api/v1/policies/evaluate?fail_on=critical", nil))
	var customRep PolicyEvaluationReport
	_ = json.Unmarshal(recCustom.Body.Bytes(), &customRep)
	if customRep.PolicySource != policyPath || customRep.TotalRules != 1 || customRep.OverallStatus != "FAIL" {
		t.Fatalf("expected custom YAML policy FAIL with 1 rule, got %+v", customRep)
	}
}

func TestGlobalZeroDaySearchAndIncidentBrief(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// Search by CVE / library name
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/search?q=log4j", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/search returned %d: %s", rec.Code, rec.Body.String())
	}
	var resp GlobalSearchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.TotalHits < 2 || resp.AffectedAppsCount < 1 {
		t.Fatalf("expected log4j hits & blast radius, got %+v", resp)
	}
	if !strings.Contains(resp.IncidentBriefMarkdown, "warehouse-erp-legacy") || !strings.Contains(resp.IncidentBriefMarkdown, "CVE-2021-44228") {
		t.Fatalf("expected incident brief to cite warehouse-erp-legacy & CVE-2021-44228:\n%s", resp.IncidentBriefMarkdown)
	}

	// Search by Git repo provenance
	recRepo := httptest.NewRecorder()
	srv.ServeHTTP(recRepo, httptest.NewRequest(http.MethodGet, "/api/v1/search?q=acme-enterprise/checkout-gateway", nil))
	var repoResp GlobalSearchResponse
	_ = json.Unmarshal(recRepo.Body.Bytes(), &repoResp)
	if repoResp.TotalHits == 0 || repoResp.AffectedAppsCount < 1 {
		t.Fatalf("expected search by Git repo to hit checkout-gateway, got %+v", repoResp)
	}

	// Search by license ID
	recLic := httptest.NewRecorder()
	srv.ServeHTTP(recLic, httptest.NewRequest(http.MethodGet, "/api/v1/search?q=AGPL-3.0-only", nil))
	var licResp GlobalSearchResponse
	_ = json.Unmarshal(recLic.Body.Bytes(), &licResp)
	if licResp.TotalHits == 0 {
		t.Fatalf("expected search by license AGPL-3.0-only to find itextpdf, got %+v", licResp)
	}
}

func TestPrometheusV060MetricsAndGitProvenanceRoundTrip(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "prov-agent-01",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "payments-worker", Environment: "prod", Team: "payments", Criticality: "tier-1"},
		Host:          model.HostInfo{Hostname: "worker-01", MachineID: "m-worker-01", OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", OSDistro: "ubuntu", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{
				PID:            77,
				Name:           "payments-worker",
				Runtime:        "go",
				RuntimeVersion: "1.23.4",
				ServedDir:      "/srv/payments",
				GitRepo:        "https://github.com/acme-enterprise/payments-worker",
				GitCommit:      "abcdef123456",
				ImageRef:       "ghcr.io/acme-enterprise/payments-worker:v1.0.0",
			},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				{
					Type:     "library",
					Name:     "custom-pdf-lib",
					Version:  "1.0.0",
					PURL:     "pkg:golang/example.com/custom-pdf-lib@v1.0.0",
					Licenses: model.MakeLicenseChoices("AGPL-3.0-only"),
				},
			},
		},
	}
	appID, err := store.IngestSnapshot(context.Background(), snap)
	if err != nil {
		t.Fatal(err)
	}

	detail, err := store.GetAppDetail(context.Background(), appID)
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.Processes) != 1 || detail.Processes[0].GitRepo != "https://github.com/acme-enterprise/payments-worker" || detail.Processes[0].GitCommit != "abcdef123456" {
		t.Fatalf("Git provenance lost on round-trip: %+v", detail.Processes)
	}
	if len(detail.Components) != 1 || detail.Components[0].License != "AGPL-3.0-only" || detail.Components[0].LicenseRisk != "high" {
		t.Fatalf("License metadata lost on round-trip: %+v", detail.Components)
	}

	bom, err := store.GetAppSBOM(context.Background(), appID)
	if err != nil || len(bom.Components) != 1 || bom.Components[0].PrimaryLicense() != "AGPL-3.0-only" {
		t.Fatalf("CycloneDX SBOM export missing licenses: %+v (err=%v)", bom, err)
	}

	srv := NewServer(store, NewCVEEnricher(store), "", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics returned %d", rec.Code)
	}
	metricsBody := rec.Body.String()
	for _, metric := range []string{
		"karon_high_risk_licenses_total 1",
		"karon_org_hygiene_score ",
		"karon_policy_violations_total ",
	} {
		if !strings.Contains(metricsBody, metric) {
			t.Errorf("/metrics missing %q:\n%s", metric, metricsBody)
		}
	}
}
