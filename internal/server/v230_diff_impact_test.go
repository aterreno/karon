package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

func TestSBOMDriftDiffAndHTTPHandler(t *testing.T) {
	ctx := context.Background()
	st, err := OpenStore(filepath.Join(t.TempDir(), "v230_diff.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	// Sweep 1: axios 1.6.0, lodash 4.17.20, legacy-xml 0.9.0
	appID, err := st.IngestSnapshot(ctx, &model.Snapshot{
		AgentID:     "agent-web-01",
		CollectedAt: time.Now().UTC().Add(-2 * time.Hour),
		App:         model.AppMeta{Name: "checkout-web", Environment: "prod", Team: "commerce"},
		Host:        model.HostInfo{Hostname: "web-01", MachineID: "m-web-01", OS: "linux", Platform: "vm"},
		Processes:   []model.ProcessInfo{{PID: 100, Name: "node", AppName: "checkout-web", Runtime: "nodejs", RuntimeVersion: "20.11.0"}},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "axios", Version: "1.6.0", PURL: "pkg:npm/axios@1.6.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
				{Type: "library", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
				{Type: "library", Name: "legacy-xml", Version: "0.9.0", PURL: "pkg:npm/legacy-xml@0.9.0", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest sweep 1: %v", err)
	}

	// Single sweep -> HasPrevious == false
	singleDiff, err := st.GetAppSBOMDiff(ctx, appID)
	if err != nil {
		t.Fatalf("GetAppSBOMDiff single: %v", err)
	}
	if singleDiff.HasPrevious || singleDiff.UnchangedCount != 3 {
		t.Fatalf("expected HasPrevious=false & UnchangedCount=3, got %+v", singleDiff)
	}

	// Sweep 2: axios bumped 1.6.0 -> 1.7.7, lodash unchanged, legacy-xml removed, zod 3.23.8 added
	_, err = st.IngestSnapshot(ctx, &model.Snapshot{
		AgentID:     "agent-web-01",
		CollectedAt: time.Now().UTC(),
		App:         model.AppMeta{Name: "checkout-web", Environment: "prod", Team: "commerce"},
		Host:        model.HostInfo{Hostname: "web-01", MachineID: "m-web-01", OS: "linux", Platform: "vm"},
		Processes:   []model.ProcessInfo{{PID: 100, Name: "node", AppName: "checkout-web", Runtime: "nodejs", RuntimeVersion: "20.11.0"}},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "axios", Version: "1.7.7", PURL: "pkg:npm/axios@1.7.7", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
				{Type: "library", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
				{Type: "library", Name: "zod", Version: "3.23.8", PURL: "pkg:npm/zod@3.23.8", Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}}},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest sweep 2: %v", err)
	}

	srv := NewServerWithOptions(st, NewCVEEnricher(st), ServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/apps/"+appID+"/sbom-diff", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET sbom-diff status=%d body=%s", rec.Code, rec.Body.String())
	}
	var diff SBOMDiffResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &diff); err != nil {
		t.Fatalf("decode diff: %v", err)
	}
	if !diff.HasPrevious || diff.AddedCount != 1 || diff.RemovedCount != 1 || diff.UpgradedCount != 1 || diff.UnchangedCount != 1 {
		t.Fatalf("unexpected diff summary: %+v", diff)
	}
	if diff.Added[0].Name != "zod" || diff.Removed[0].Name != "legacy-xml" || diff.Upgraded[0].OldVersion != "1.6.0" || diff.Upgraded[0].NewVersion != "1.7.7" {
		t.Fatalf("unexpected diff details: %+v", diff)
	}

	// Team-scoped RBAC should return 403 for unrelated team
	rbReq := httptest.NewRequest(http.MethodGet, "/api/v1/apps/"+appID+"/sbom-diff", nil)
	rbReq.Header.Set("X-Karon-Demo-Role", "team:payments")
	rbRec := httptest.NewRecorder()
	srv.ServeHTTP(rbRec, rbReq)
	if rbRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong team, got %d", rbRec.Code)
	}
}

func TestTopFixesBlastRadiusImpactSimulator(t *testing.T) {
	ctx := context.Background()
	st, err := OpenStore(filepath.Join(t.TempDir(), "v230_impact.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer st.Close()

	// App 1 (payments, internet-exposed -> postgres outbound -> creates live Attack Path!)
	_, err = st.IngestSnapshot(ctx, &model.Snapshot{
		AgentID:     "agent-pay",
		CollectedAt: time.Now().UTC(),
		App:         model.AppMeta{Name: "payments-gateway", Environment: "prod", Team: "payments", Criticality: "tier-1"},
		Host:        model.HostInfo{Hostname: "pay-01", MachineID: "m-pay-01", OS: "linux", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{{
			PID: 101, Name: "java", AppName: "payments-gateway", Runtime: "java", RuntimeVersion: "17.0.10",
			Exposure: "internet", ListeningPorts: []uint32{8443},
			OutboundConns: []model.OutboundConnection{{RemoteIP: "10.0.1.50", RemotePort: 5432, Protocol: "postgres"}},
		}},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "maven"},
						{Name: "karon:loaded_in_memory", Value: "true"},
					},
				},
				{
					Type: "library", Name: "commons-text", Version: "1.9", PURL: "pkg:maven/org.apache.commons/commons-text@1.9",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "maven"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest payments: %v", err)
	}

	// App 2 (analytics, npm axios medium CVE)
	_, err = st.IngestSnapshot(ctx, &model.Snapshot{
		AgentID:     "agent-an",
		CollectedAt: time.Now().UTC(),
		App:         model.AppMeta{Name: "analytics-ui", Environment: "prod", Team: "analytics"},
		Host:        model.HostInfo{Hostname: "an-01", MachineID: "m-an-01", OS: "linux", Platform: "vm"},
		Processes:   []model.ProcessInfo{{PID: 202, Name: "node", AppName: "analytics-ui", Runtime: "nodejs", RuntimeVersion: "20.11.0", Exposure: "network"}},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.5",
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "axios", Version: "1.6.0", PURL: "pkg:npm/axios@1.6.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ingest analytics: %v", err)
	}

	_ = st.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2021-44228", Severity: "CRITICAL", CVSSScore: 10.0, Summary: "Log4Shell", IsKEV: true,
		PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Ecosystem: "maven", PackageName: "log4j-core", InstalledVersion: "2.14.1", FixedVersion: "2.17.1",
	})
	_ = st.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2021-45046", Severity: "CRITICAL", CVSSScore: 9.0, Summary: "Log4j DoS/RCE", IsKEV: true,
		PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Ecosystem: "maven", PackageName: "log4j-core", InstalledVersion: "2.14.1", FixedVersion: "2.17.2",
	})
	_ = st.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2022-42889", Severity: "HIGH", CVSSScore: 8.8, Summary: "Text4Shell",
		PURL: "pkg:maven/org.apache.commons/commons-text@1.9", Ecosystem: "maven", PackageName: "commons-text", InstalledVersion: "1.9", FixedVersion: "1.10.0",
	})
	_ = st.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2024-39338", Severity: "MEDIUM", CVSSScore: 6.1, Summary: "Axios SSRF",
		PURL: "pkg:npm/axios@1.6.0", Ecosystem: "npm", PackageName: "axios", InstalledVersion: "1.6.0", FixedVersion: "1.7.4",
	})

	srv := NewServerWithOptions(st, NewCVEEnricher(st), ServerOptions{})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/remediation/impact?limit=3", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET remediation/impact status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sim RemediationImpactResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &sim); err != nil {
		t.Fatalf("decode impact: %v", err)
	}
	if len(sim.TopFixes) != 3 {
		t.Fatalf("expected 3 top fixes, got %d", len(sim.TopFixes))
	}
	top := sim.TopFixes[0]
	if top.PackageName != "log4j-core" || top.KEVEliminated != 2 || top.ConfirmedLoadedEliminated != 2 || top.RecommendedVersion != "2.17.2" {
		t.Fatalf("expected log4j-core ranked #1 with 2 KEVs, 2 loaded, fix 2.17.2; got %+v", top)
	}
	if top.AttackPathsBroken < 1 {
		t.Errorf("expected log4j-core fix to break >=1 live attack path, got %d", top.AttackPathsBroken)
	}
	if sim.Summary.TopNKEVPct != 100 || !strings.Contains(sim.Summary.Headline, "100% of CISA KEVs") {
		t.Errorf("unexpected summary: %+v", sim.Summary)
	}

	// Verify analytics team RBAC only sees axios (never leaks payments team's log4j-core)
	anReq := httptest.NewRequest(http.MethodGet, "/api/v1/remediation/impact", nil)
	anReq.Header.Set("X-Karon-Demo-Role", "team:analytics")
	anRec := httptest.NewRecorder()
	srv.ServeHTTP(anRec, anReq)
	var anSim RemediationImpactResponse
	_ = json.Unmarshal(anRec.Body.Bytes(), &anSim)
	if len(anSim.TopFixes) != 1 || anSim.TopFixes[0].PackageName != "axios" || !strings.Contains(anSim.TopFixes[0].UpgradeCommand, "npm install axios@1.7.4") {
		t.Fatalf("expected analytics-scoped impact to only show axios, got %+v", anSim.TopFixes)
	}
}
