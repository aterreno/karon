package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPostgresDialectDetectionRebindAndDDL(t *testing.T) {
	if !isPostgresDSN("postgres://karon:secret@db.internal:5432/karon?sslmode=require") {
		t.Fatal("expected postgres:// detected as Postgres DSN")
	}
	if !isPostgresDSN("postgresql://localhost/karon") {
		t.Fatal("expected postgresql:// detected as Postgres DSN")
	}
	if !isPostgresDSN("host=127.0.0.1 port=5432 user=karon dbname=karon") {
		t.Fatal("expected libpq key=value detected as Postgres DSN")
	}
	if isPostgresDSN("karon.db") || isPostgresDSN(":memory:") || isPostgresDSN("/data/karon.db") {
		t.Fatal("SQLite paths must not be detected as Postgres DSN")
	}

	rawSQL := `SELECT * FROM apps WHERE id = ? AND name != 'what? ''really?''' AND env = ? LIMIT ? OFFSET ?`
	gotPG := rebindSQL(dialectPostgres, rawSQL)
	wantPG := `SELECT * FROM apps WHERE id = $1 AND name != 'what? ''really?''' AND env = $2 LIMIT $3 OFFSET $4`
	if gotPG != wantPG {
		t.Fatalf("rebindSQL mismatch:\n got: %s\nwant: %s", gotPG, wantPG)
	}
	if rebindSQL(dialectSQLite, rawSQL) != rawSQL {
		t.Fatal("rebindSQL must leave SQLite queries untouched")
	}

	stmts := schemaStatements(dialectPostgres)
	joined := strings.Join(stmts, "\n")
	if strings.Contains(joined, "AUTOINCREMENT") {
		t.Fatal("Postgres DDL must not contain SQLite AUTOINCREMENT")
	}
	if !strings.Contains(joined, "BIGSERIAL PRIMARY KEY") || !strings.Contains(joined, "DOUBLE PRECISION") {
		t.Fatal("Postgres DDL missing BIGSERIAL or DOUBLE PRECISION")
	}
}

func TestLivePostgresBackendOptional(t *testing.T) {
	dsn := os.Getenv("KARON_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("KARON_TEST_POSTGRES_DSN not set; skipping live Postgres integration test")
	}
	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatalf("OpenStore(postgres): %v", err)
	}
	defer store.Close()

	if store.Dialect() != "postgres" {
		t.Fatalf("expected postgres dialect, got %q", store.Dialect())
	}
	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData on postgres: %v", err)
	}
	ov, err := store.GetOverview(ctx)
	if err != nil || ov.TotalApps < 15 || ov.KEVCount < 3 {
		t.Fatalf("unexpected postgres overview: %+v (err=%v)", ov, err)
	}
	apps, err := store.ListApps(ctx, "prod", "", "")
	if err != nil || len(apps) < 14 {
		t.Fatalf("postgres ListApps: len=%d err=%v", len(apps), err)
	}
	detail, err := store.GetAppDetail(ctx, "store-pos-gateway-iis::prod")
	if err != nil || len(detail.Processes) != 1 || len(detail.Vulnerabilities) != 1 {
		t.Fatalf("unexpected postgres GetAppDetail: %+v (err=%v)", detail, err)
	}
	if bom, err := store.GetAppSBOM(ctx, "store-pos-gateway-iis::prod"); err != nil || len(bom.Components) == 0 {
		t.Fatalf("postgres GetAppSBOM: err=%v", err)
	}
	if rts, err := store.ListRuntimeMatrix(ctx, ""); err != nil || len(rts) < 5 {
		t.Fatalf("postgres ListRuntimeMatrix: len=%d err=%v", len(rts), err)
	}
	if leg, err := store.ListLegacyRadar(ctx); err != nil || len(leg) == 0 {
		t.Fatalf("postgres ListLegacyRadar: len=%d err=%v", len(leg), err)
	}
	if hosts, err := store.ListHosts(ctx, ""); err != nil || len(hosts) < 15 {
		t.Fatalf("postgres ListHosts: len=%d err=%v", len(hosts), err)
	}
	if comps, err := store.ListComponentsPaged(ctx, "", "NuGet", "", 10, 0); err != nil || len(comps) < 2 {
		t.Fatalf("postgres ListComponentsPaged: len=%d err=%v", len(comps), err)
	}
	if kevs, err := store.ListVulnerabilities(ctx, "KEV", "", ""); err != nil || len(kevs) < 3 {
		t.Fatalf("postgres ListVulnerabilities(KEV): len=%d err=%v", len(kevs), err)
	}
	if fresh, err := store.ListFreshVulnerabilityIDs(ctx, 24*time.Hour); err != nil || len(fresh) == 0 {
		t.Fatalf("postgres ListFreshVulnerabilityIDs: len=%d err=%v", len(fresh), err)
	}
	if err := store.RefreshKEVFlags(ctx); err != nil {
		t.Fatalf("postgres RefreshKEVFlags: %v", err)
	}
	if evs, err := store.ListChangeEvents(ctx, "", "", 20); err != nil || len(evs) < 3 {
		t.Fatalf("postgres ListChangeEvents: len=%d err=%v", len(evs), err)
	}
	if certs, err := store.ListTLSCerts(ctx, ""); err != nil || len(certs) < 2 {
		t.Fatalf("postgres ListTLSCerts: len=%d err=%v", len(certs), err)
	}
	if compRep, err := store.EvaluateCompliance(ctx, "dora"); err != nil || len(compRep.Controls) != 6 {
		t.Fatalf("postgres EvaluateCompliance: err=%v", err)
	}
	if licRep, err := store.GetLicenseSummary(ctx, "high"); err != nil || len(licRep.Findings) < 2 {
		t.Fatalf("postgres GetLicenseSummary: %+v (err=%v)", licRep, err)
	}
	if scRep, err := store.GetScorecards(ctx); err != nil || len(scRep.Teams) < 5 || len(scRep.Trends) < 15 {
		t.Fatalf("postgres GetScorecards: teams=%d trends=%d err=%v", len(scRep.Teams), len(scRep.Trends), err)
	}
	if polRep, err := store.EvaluatePolicies(ctx, DefaultPolicyRules(), "defaults", "", "high"); err != nil || polRep.TotalRules != 7 || polRep.OverallStatus != "FAIL" {
		t.Fatalf("postgres EvaluatePolicies: %+v (err=%v)", polRep, err)
	}
	if srchRep, err := store.GlobalSearch(ctx, "log4j"); err != nil || srchRep.TotalHits < 2 {
		t.Fatalf("postgres GlobalSearch: %+v (err=%v)", srchRep, err)
	}
	if bsYAML, err := store.RenderBackstageCatalogYAML(ctx, "order-fulfilment-api::prod"); err != nil || !strings.Contains(bsYAML, "backstage.io/v1alpha1") {
		t.Fatalf("postgres RenderBackstageCatalogYAML: err=%v", err)
	}
	if topoRep, err := store.GetServiceTopology(ctx); err != nil || topoRep.TotalEdges < 6 || len(topoRep.AttackPaths) < 2 {
		t.Fatalf("postgres GetServiceTopology: edges=%d paths=%d err=%v", topoRep.TotalEdges, len(topoRep.AttackPaths), err)
	}
	if postRep, err := store.GetPostureSummary(ctx, "", ""); err != nil || postRep.TotalFindings < 4 {
		t.Fatalf("postgres GetPostureSummary: total=%d err=%v", postRep.TotalFindings, err)
	}
	if vexList, err := store.ListVEXStatements(ctx, ""); err != nil || len(vexList) < 2 {
		t.Fatalf("postgres ListVEXStatements: len=%d err=%v", len(vexList), err)
	}
	if ovx, err := store.BuildOpenVEXDocument(ctx); err != nil || len(ovx.Statements) < 2 {
		t.Fatalf("postgres BuildOpenVEXDocument: err=%v", err)
	}
	if sd, err := store.BuildSlackDigest(ctx, false); err != nil || sd.SummaryText == "" {
		t.Fatalf("postgres BuildSlackDigest: err=%v", err)
	}
	if sn, err := store.BuildServiceNowPreview(ctx, ServiceNowConfig{}); err != nil || len(sn.CMDBRecords) < 15 || len(sn.Incidents) < 3 {
		t.Fatalf("postgres BuildServiceNowPreview: err=%v", err)
	}
	if br, err := store.BuildExecutiveBriefing(ctx, DefaultPolicyRules(), "defaults"); err != nil || !strings.Contains(RenderExecutiveBriefingHTML(br), "Karon Executive") {
		t.Fatalf("postgres BuildExecutiveBriefing: err=%v", err)
	}
	if kit, err := store.GenerateAIFixKit(ctx, "warehouse-erp-legacy::prod"); err != nil || !strings.Contains(kit.RenovateJSON, "log4j-core") || !strings.Contains(kit.ClaudeCodePrompt, "CVE-2021-44228") {
		t.Fatalf("postgres GenerateAIFixKit: err=%v", err)
	}
	var csvOut strings.Builder
	if err := store.ExportInventoryCSV(ctx, &csvOut); err != nil || !strings.Contains(csvOut.String(), "store-pos-gateway-iis") {
		t.Fatalf("postgres ExportInventoryCSV: err=%v", err)
	}
	if _, err := store.PruneStaleData(ctx, 72*time.Hour, 2*time.Hour, 168*time.Hour); err != nil {
		t.Fatalf("PruneStaleData on postgres: %v", err)
	}
}

func TestWindowsServerAndDotnetFrameworkEOL(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	if eol := EvaluateOSEOL("windows-server", "2012 R2", now); eol.Status != "eol" {
		t.Fatalf("Windows Server 2012 R2 should be eol, got %+v", eol)
	}
	if eol := EvaluateOSEOL("windows-server", "2022", now); eol.Status != "supported" {
		t.Fatalf("Windows Server 2022 should be supported, got %+v", eol)
	}
	if eol := EvaluateRuntimeEOL("dotnet-framework", "4.6.1", now); eol.Status != "eol" {
		t.Fatalf(".NET Framework 4.6.1 should be eol, got %+v", eol)
	}
	if eol := EvaluateRuntimeEOL("dotnet-framework", "4.6.2", now); eol.Status != "supported" {
		t.Fatalf(".NET Framework 4.6.2 (3-part match) should be supported in mid-2026, got %+v", eol)
	}
	if eol := EvaluateRuntimeEOL("dotnet-framework", "4.8", now); eol.Status != "supported" {
		t.Fatalf(".NET Framework 4.8 should be supported, got %+v", eol)
	}
}

func TestRemediationPlaybookAndOptionalLLMEnhancement(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatal(err)
	}

	// 1. Deterministic brief via HTTP endpoint on Log4Shell + Java 8 + RHEL 7.9 legacy app
	srv := NewServer(store, NewCVEEnricher(store), "", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/apps/warehouse-erp-legacy::prod/remediation", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET remediation returned %d: %s", rec.Code, rec.Body.String())
	}

	var brief RemediationBrief
	if err := json.Unmarshal(rec.Body.Bytes(), &brief); err != nil {
		t.Fatalf("decode brief: %v", err)
	}
	if brief.RiskRating != "CRITICAL" || brief.RiskScore < 70 {
		t.Fatalf("expected CRITICAL risk for warehouse-erp-legacy, got %s (%d)", brief.RiskRating, brief.RiskScore)
	}
	if brief.GeneratedBy != "karon-playbook-engine" {
		t.Fatalf("expected deterministic playbook engine, got %q", brief.GeneratedBy)
	}
	if len(brief.Steps) < 4 || brief.Steps[0].Priority != "P0" || !brief.Steps[0].IsKEV {
		t.Fatalf("expected P0 CISA KEV step first, got %+v", brief.Steps)
	}
	if !strings.Contains(brief.MarkdownReport, "CVE-2021-44228") || !strings.Contains(brief.MarkdownReport, "2.17.1") {
		t.Fatalf("expected Log4Shell fix details in MarkdownReport:\n%s", brief.MarkdownReport)
	}

	// 2. Windows IIS + .NET Framework 4.6.1 + NuGet remediation check
	recWin := httptest.NewRecorder()
	srv.ServeHTTP(recWin, httptest.NewRequest(http.MethodGet, "/api/v1/apps/store-pos-gateway-iis::prod/remediation", nil))
	if recWin.Code != http.StatusOK {
		t.Fatalf("GET windows remediation returned %d", recWin.Code)
	}
	var winBrief RemediationBrief
	_ = json.Unmarshal(recWin.Body.Bytes(), &winBrief)
	if !strings.Contains(winBrief.MarkdownReport, "dotnet add package System.Text.Encodings.Web --version 4.5.1") {
		t.Fatalf("expected NuGet upgrade command in Windows IIS brief:\n%s", winBrief.MarkdownReport)
	}
	if !strings.Contains(winBrief.MarkdownReport, `targetFramework="4.8.1"`) {
		t.Fatalf("expected web.config .NET Framework upgrade snippet in Windows IIS brief:\n%s", winBrief.MarkdownReport)
	}

	// 3. Optional Gemini LLM enhancement (mocked in-memory) — verify zero cmdlines/IPs leak in prompt
	var capturedPrompt string
	geminiAdvisor := NewRemediationAdvisor(LLMConfig{
		Provider: "gemini",
		APIKey:   "AIza-test-key",
		Model:    "gemini-2.5-flash",
	})
	geminiAdvisor.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			capturedPrompt = string(raw)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(
					`{"candidates":[{"content":{"parts":[{"text":"• Patch Log4j2 to 2.17.1 and Spring Core to 5.3.18 immediately.\n• Replatform off RHEL 7.9 and OpenJDK 8 to OpenJDK 21 LTS containers.\n• Verify CI build reproducibility before cutover."}]}}]}`,
				)),
			}, nil
		}),
	}

	detail, _ := store.GetAppDetail(ctx, "warehouse-erp-legacy::prod")
	aiBrief := geminiAdvisor.Generate(ctx, detail)
	if aiBrief.GeneratedBy != "gemini/gemini-2.5-flash" {
		t.Fatalf("expected gemini/gemini-2.5-flash, got %q", aiBrief.GeneratedBy)
	}
	if !strings.Contains(aiBrief.AINarrative, "Log4j2") {
		t.Fatalf("expected AI narrative populated, got %q", aiBrief.AINarrative)
	}
	if strings.Contains(capturedPrompt, "10.120.4.22") || strings.Contains(capturedPrompt, "bootstrap.jar") {
		t.Fatalf("LLM prompt must never include raw host IPs or process cmdlines: %s", capturedPrompt)
	}

	// 4. Nonexistent app returns 404
	rec404 := httptest.NewRecorder()
	srv.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/api/v1/apps/missing::prod/remediation", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown app remediation, got %d", rec404.Code)
	}
}
