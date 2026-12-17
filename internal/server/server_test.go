package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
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

func TestIngestAndLandscapeQueries(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open in-memory store: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("seed demo data: %v", err)
	}

	// Verify Overview KPIs
	ov, err := store.GetOverview(ctx)
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	if ov.TotalApps < 5 {
		t.Fatalf("expected >=5 seeded apps, got %d", ov.TotalApps)
	}
	if ov.EOLProcesses < 3 || ov.ShadowProcesses < 1 || ov.LegacyProcesses < 2 {
		t.Fatalf("expected EOL/shadow/legacy seeded metrics, got eol=%d shadow=%d legacy=%d",
			ov.EOLProcesses, ov.ShadowProcesses, ov.LegacyProcesses)
	}
	if ov.UniqueCVEs < 5 {
		t.Fatalf("expected >=5 unique CVEs, got %d", ov.UniqueCVEs)
	}
	if ov.SeverityCounts["CRITICAL"] < 2 {
		t.Fatalf("expected >=2 critical vuln instances, got %d", ov.SeverityCounts["CRITICAL"])
	}

	// Verify Runtime Matrix
	rtRows, err := store.ListRuntimeMatrix(ctx, "")
	if err != nil {
		t.Fatalf("ListRuntimeMatrix: %v", err)
	}
	if len(rtRows) < 5 {
		t.Fatalf("expected >=5 distinct runtime versions, got %d", len(rtRows))
	}

	// Verify CVE Blast Radius join
	vulns, err := store.ListVulnerabilities(ctx, "CRITICAL", "", "")
	if err != nil {
		t.Fatalf("ListVulnerabilities: %v", err)
	}
	if len(vulns) == 0 || len(vulns[0].BlastRadius) == 0 {
		t.Fatalf("expected critical CVEs with non-empty blast radius")
	}

	// Verify HTTP API ingest + CycloneDX SBOM export
	enricher := NewCVEEnricher(store)
	srv := NewServer(store, enricher, "test-token", "")

	snap := model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "test-agent",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "checkout-svc", Environment: "prod", Team: "checkout"},
		Host:          model.HostInfo{Hostname: "checkout-01", MachineID: "m-checkout-01", OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 10, Name: "node", Runtime: "nodejs", RuntimeVersion: "22.1.0", ServedDir: "/srv/checkout", Framework: "Express"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components: []model.CycloneDXComponent{
				{
					Type:    "library",
					Name:    "express",
					Version: "4.19.2",
					PURL:    "pkg:npm/express@4.19.2",
					Properties: []model.CycloneDXProperty{
						{Name: "karon:ecosystem", Value: "npm"},
						{Name: "karon:source_dir", Value: "/srv/checkout"},
					},
				},
			},
		},
	}

	body, _ := json.Marshal(snap)

	// Missing auth -> 401
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(body))
	recUnauth := httptest.NewRecorder()
	srv.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", recUnauth.Code)
	}

	// Valid auth -> 202
	reqAuth := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(body))
	reqAuth.Header.Set("Authorization", "Bearer test-token")
	recAuth := httptest.NewRecorder()
	srv.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusAccepted {
		t.Fatalf("expected 202 with API key, got %d: %s", recAuth.Code, recAuth.Body.String())
	}

	// Export CycloneDX SBOM
	reqSBOM := httptest.NewRequest(http.MethodGet, "/api/v1/apps/checkout-svc::prod/sbom", nil)
	recSBOM := httptest.NewRecorder()
	srv.ServeHTTP(recSBOM, reqSBOM)
	if recSBOM.Code != http.StatusOK {
		t.Fatalf("expected 200 on SBOM export, got %d", recSBOM.Code)
	}
	var bom model.CycloneDXBOM
	if err := json.Unmarshal(recSBOM.Body.Bytes(), &bom); err != nil {
		t.Fatalf("decode SBOM JSON: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || len(bom.Components) != 1 {
		t.Fatalf("unexpected SBOM payload: %+v", bom)
	}
}

func TestAgentEndToEndGzipAndSPA(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	cfg := agent.DefaultConfig()
	cfg.App.Name = "live-local-app"
	cfg.App.Environment = "dev"
	cfg.App.Team = "core-eng"

	hostInfo := agent.CollectHostInfo()
	crawler := agent.NewProcessCrawler(cfg)
	procs, err := crawler.Crawl()
	if err != nil {
		t.Fatalf("crawl: %v", err)
	}
	sbomCol := agent.NewSBOMCollector(cfg)
	bom, scanInfo := sbomCol.Collect(hostInfo, procs)

	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       cfg.AgentID,
		AgentVersion:  "0.1.0",
		CollectedAt:   time.Now().UTC(),
		App:           cfg.App,
		Host:          hostInfo,
		Processes:     procs,
		SBOM:          bom,
		Scanner:       scanInfo,
	}

	// Gzip-compress payload just like agent.Client does
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(raw)
	_ = gz.Close()

	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><title>Karon</title>"), 0o600); err != nil {
		t.Fatalf("write test index.html: %v", err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", webDir)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", &gzBuf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify app detail via API
	reqDetail := httptest.NewRequest(http.MethodGet, "/api/v1/apps/live-local-app::dev", nil)
	recDetail := httptest.NewRecorder()
	srv.ServeHTTP(recDetail, reqDetail)
	if recDetail.Code != http.StatusOK {
		t.Fatalf("expected 200 on app detail, got %d: %s", recDetail.Code, recDetail.Body.String())
	}
	var detail AppDetailResponse
	if err := json.Unmarshal(recDetail.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.App.Name != "live-local-app" || len(detail.Hosts) != 1 {
		t.Fatalf("unexpected app detail: app=%+v hosts=%d", detail.App, len(detail.Hosts))
	}

	// Verify SPA index.html is served at / and /app fallback
	for _, route := range []string{"/", "/app"} {
		reqUI := httptest.NewRequest(http.MethodGet, route, nil)
		recUI := httptest.NewRecorder()
		srv.ServeHTTP(recUI, reqUI)
		if recUI.Code != http.StatusOK || !strings.Contains(recUI.Body.String(), "Karon") {
			t.Fatalf("expected index.html at %s, got status=%d", route, recUI.Code)
		}
	}
}

func TestMultiAppHostAttributionAndStaleReplacement(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	ctx := context.Background()

	// Single shared VM running two separate mapped apps in two different folders
	snap1 := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "shared-vm-agent",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "shared-host", Environment: "prod", Team: "platform"},
		Host:          model.HostInfo{Hostname: "vm-shared-01", MachineID: "vm-shared-01", OS: "linux", OSName: "RHEL", OSVersion: "9.3", Platform: "vmware"},
		Processes: []model.ProcessInfo{
			{PID: 100, Name: "java", Runtime: "java", RuntimeVersion: "17.0.9", ServedDir: "/opt/app-a", AppName: "app-a"},
			{PID: 200, Name: "node", Runtime: "nodejs", RuntimeVersion: "20.11.0", ServedDir: "/opt/app-b", AppName: "app-b"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "spring-core", Version: "6.1.0", PURL: "pkg:maven/org.springframework/spring-core@6.1.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "Maven"}, {Name: "karon:source_dir", Value: "/opt/app-a"}},
				},
				{
					Type: "library", Name: "express", Version: "4.18.2", PURL: "pkg:npm/express@4.18.2",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}, {Name: "karon:source_dir", Value: "/opt/app-b"}},
				},
			},
		},
	}

	if _, err := store.IngestSnapshot(ctx, snap1); err != nil {
		t.Fatalf("ingest snap1: %v", err)
	}

	detailA, err := store.GetAppDetail(ctx, "app-a::prod")
	if err != nil {
		t.Fatalf("GetAppDetail app-a: %v", err)
	}
	if len(detailA.Processes) != 1 || len(detailA.Components) != 1 || detailA.Components[0].Name != "spring-core" {
		t.Fatalf("expected app-a to own spring-core only, got procs=%d comps=%+v", len(detailA.Processes), detailA.Components)
	}

	detailB, err := store.GetAppDetail(ctx, "app-b::prod")
	if err != nil {
		t.Fatalf("GetAppDetail app-b: %v", err)
	}
	if len(detailB.Processes) != 1 || len(detailB.Components) != 1 || detailB.Components[0].Name != "express" {
		t.Fatalf("expected app-b to own express only, got procs=%d comps=%+v", len(detailB.Processes), detailB.Components)
	}

	// Re-scan app-a with upgraded Node/Java runtime -> stale process PID 100 should be replaced by PID 105
	snap2 := *snap1
	snap2.Processes = []model.ProcessInfo{
		{PID: 105, Name: "java", Runtime: "java", RuntimeVersion: "21.0.2", ServedDir: "/opt/app-a", AppName: "app-a"},
	}
	if _, err := store.IngestSnapshot(ctx, &snap2); err != nil {
		t.Fatalf("ingest snap2: %v", err)
	}
	detailA2, _ := store.GetAppDetail(ctx, "app-a::prod")
	if len(detailA2.Processes) != 1 || detailA2.Processes[0].PID != 105 || detailA2.Processes[0].RuntimeVersion != "21.0.2" {
		t.Fatalf("expected PID 105 (java 21.0.2) to replace stale PID 100, got %+v", detailA2.Processes)
	}

	// Verify two Kubernetes pods on the same node sharing identical WORKDIR (/app) get separate SBOMs via karon:app
	snapK8s := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "k8s-gke-node-1",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "gcp-gke-retail", Environment: "prod", Team: "gcp-k8s"},
		Host:          model.HostInfo{Hostname: "gke-node-1", MachineID: "k8s-node/gke-node-1", OS: "linux", OSName: "COS", OSVersion: "129", Platform: "kubernetes", K8sNode: "gke-node-1"},
		Processes: []model.ProcessInfo{
			{PID: 501, Name: "python3", Runtime: "python", RuntimeVersion: "3.11.18", ServedDir: "/app", AppName: "gke-pricing-py"},
			{PID: 502, Name: "node", Runtime: "nodejs", RuntimeVersion: "20.20.2", ServedDir: "/app", AppName: "gke-checkout-node"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components: []model.CycloneDXComponent{
				{
					Type: "library", Name: "Flask", Version: "2.0.1", PURL: "pkg:pypi/flask@2.0.1",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "PyPI"}, {Name: "karon:source_dir", Value: "/app"}, {Name: "karon:app", Value: "gke-pricing-py"}},
				},
				{
					Type: "library", Name: "lodash", Version: "4.17.15", PURL: "pkg:npm/lodash@4.17.15",
					Properties: []model.CycloneDXProperty{{Name: "karon:ecosystem", Value: "npm"}, {Name: "karon:source_dir", Value: "/app"}, {Name: "karon:app", Value: "gke-checkout-node"}},
				},
			},
		},
	}
	if _, err := store.IngestSnapshot(ctx, snapK8s); err != nil {
		t.Fatalf("ingest snapK8s: %v", err)
	}
	gkePy, err := store.GetAppDetail(ctx, "gke-pricing-py::prod")
	if err != nil || len(gkePy.Components) != 1 || gkePy.Components[0].Name != "Flask" {
		t.Fatalf("expected gke-pricing-py to own Flask only despite shared /app, err=%v comps=%+v", err, gkePy.Components)
	}
	gkeNode, err := store.GetAppDetail(ctx, "gke-checkout-node::prod")
	if err != nil || len(gkeNode.Components) != 1 || gkeNode.Components[0].Name != "lodash" {
		t.Fatalf("expected gke-checkout-node to own lodash only despite shared /app, err=%v comps=%+v", err, gkeNode.Components)
	}

	// Verify REST filter endpoints & error responses
	srv := NewServer(store, NewCVEEnricher(store), "", "")
	for _, tc := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/api/v1/health", http.StatusOK},
		{http.MethodGet, "/api/v1/overview", http.StatusOK},
		{http.MethodGet, "/api/v1/apps?env=prod&q=app-a", http.StatusOK},
		{http.MethodGet, "/api/v1/apps/nonexistent::prod", http.StatusNotFound},
		{http.MethodGet, "/api/v1/runtimes?runtime=java", http.StatusOK},
		{http.MethodGet, "/api/v1/legacy", http.StatusOK},
		{http.MethodGet, "/api/v1/export/inventory.csv", http.StatusOK},
		{http.MethodGet, "/api/v1/hosts?platform=vmware", http.StatusOK},
		{http.MethodGet, "/api/v1/components?q=spring&ecosystem=Maven", http.StatusOK},
		{http.MethodGet, "/api/v1/vulnerabilities?severity=CRITICAL", http.StatusOK},
		{http.MethodGet, "/api/v1/vulnerabilities/status", http.StatusOK},
		{http.MethodPost, "/api/v1/snapshots", http.StatusBadRequest},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{bad-json"))
		if tc.method == http.MethodGet {
			req = httptest.NewRequest(tc.method, tc.path, nil)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s %s -> got %d, want %d (body=%s)", tc.method, tc.path, rec.Code, tc.status, rec.Body.String())
		}
	}
}

func TestAllSeededAppsHaveNonNullArrays(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("seed demo data: %v", err)
	}

	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// Fetch every seeded app and verify /api/v1/apps/{id} never returns null arrays
	listRec := httptest.NewRecorder()
	srv.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/api/v1/apps", nil))
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps returned %d", listRec.Code)
	}
	var apps []AppSummary
	if err := json.Unmarshal(listRec.Body.Bytes(), &apps); err != nil {
		t.Fatalf("decode apps: %v", err)
	}
	if len(apps) < 10 {
		t.Fatalf("expected >=10 seeded apps, got %d", len(apps))
	}

	for _, a := range apps {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/apps/"+a.ID, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/apps/%s returned %d", a.ID, rec.Code)
		}
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode app detail %s: %v", a.ID, err)
		}
		for _, field := range []string{"hosts", "processes", "components", "vulnerabilities", "tls_certs"} {
			if _, ok := raw[field].([]any); !ok {
				t.Errorf("app %s: field %q is %T (%v), want JSON array []", a.ID, field, raw[field], raw[field])
			}
		}
	}
}
