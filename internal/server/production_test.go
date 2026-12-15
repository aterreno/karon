package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGzipBombRejected(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// Build a highly compressible ~70 MiB JSON-ish payload (>64 MiB decompressed cap, <1 MiB compressed)
	var gzBuf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&gzBuf, gzip.BestSpeed)
	_, _ = gz.Write([]byte(`{"app":{"name":"bomb"},"pad":"`))
	chunk := bytes.Repeat([]byte("A"), 1<<20) // 1 MiB of 'A'
	for i := 0; i < 70; i++ {
		_, _ = gz.Write(chunk)
	}
	_, _ = gz.Write([]byte(`"}`))
	_ = gz.Close()

	if gzBuf.Len() > 1<<20 {
		t.Fatalf("expected compressed gzip bomb <1MiB, got %d bytes", gzBuf.Len())
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", &gzBuf)
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large for gzip bomb, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestReadAuthCORSAndSecurityHeaders(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	// 1. No CORSOrigin configured -> no wildcard Access-Control-Allow-Origin; ReadAPIKey enforced
	srv := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		APIKey:     "ingest-secret",
		ReadAPIKey: "read-secret",
	})

	// Health stays open for Kubernetes probes
	recHealth := httptest.NewRecorder()
	srv.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200 without read key, got %d", recHealth.Code)
	}
	if recHealth.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected empty CORS header by default, got %q", recHealth.Header().Get("Access-Control-Allow-Origin"))
	}
	if recHealth.Header().Get("X-Content-Type-Options") != "nosniff" || recHealth.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing baseline security headers: %+v", recHealth.Header())
	}

	// Protected read routes require ReadAPIKey
	for _, path := range []string{"/api/v1/overview", "/api/v1/apps", "/metrics"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without read token: got %d, want 401", path, rec.Code)
		}

		reqWrong := httptest.NewRequest(http.MethodGet, path, nil)
		reqWrong.Header.Set("Authorization", "Bearer wrong-token")
		recWrong := httptest.NewRecorder()
		srv.ServeHTTP(recWrong, reqWrong)
		if recWrong.Code != http.StatusUnauthorized {
			t.Fatalf("%s with wrong read token: got %d, want 401", path, recWrong.Code)
		}

		reqOK := httptest.NewRequest(http.MethodGet, path, nil)
		reqOK.Header.Set("Authorization", "Bearer read-secret")
		recOK := httptest.NewRecorder()
		srv.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("%s with valid read token: got %d, want 200", path, recOK.Code)
		}
	}

	// 2. Explicit CORSOrigin emits exact origin + Vary: Origin
	srvCORS := NewServerWithOptions(store, NewCVEEnricher(store), ServerOptions{
		CORSOrigin: "https://karon.corp.internal",
	})
	recOpt := httptest.NewRecorder()
	srvCORS.ServeHTTP(recOpt, httptest.NewRequest(http.MethodOptions, "/api/v1/overview", nil))
	if recOpt.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for OPTIONS, got %d", recOpt.Code)
	}
	if got := recOpt.Header().Get("Access-Control-Allow-Origin"); got != "https://karon.corp.internal" {
		t.Fatalf("unexpected CORS origin: %q", got)
	}
	if got := recOpt.Header().Get("Vary"); !strings.Contains(got, "Origin") {
		t.Fatalf("expected Vary: Origin, got %q", got)
	}
}

func TestSyncEndpointRateLimit(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	enricher := NewCVEEnricher(store)
	enricher.SetGrypeEnabled(false)
	store.KEV().feedURL = "" // keep offline & instant

	srv := NewServerWithOptions(store, enricher, ServerOptions{
		SyncCooldown: 30 * time.Second,
	})

	rec1 := httptest.NewRecorder()
	srv.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/api/v1/vulnerabilities/sync", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("first manual sync: got %d, want 200", rec1.Code)
	}

	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/vulnerabilities/sync", nil))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("immediate second manual sync: got %d, want 429", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}
}

func TestSPAPathTraversalAndCacheHeaders(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	parentDir := t.TempDir()
	webDir := filepath.Join(parentDir, "dist")
	assetsDir := filepath.Join(webDir, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(parentDir, "secret.txt"), []byte("TOP-SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>Karon</html>"), 0o600)
	_ = os.WriteFile(filepath.Join(assetsDir, "bundle-abc123.js"), []byte("console.log('ok');"), 0o600)

	srv := NewServer(store, NewCVEEnricher(store), "", webDir)

	// Index HTML must not be aggressively cached
	recIdx := httptest.NewRecorder()
	srv.ServeHTTP(recIdx, httptest.NewRequest(http.MethodGet, "/app/vulnerabilities", nil))
	if recIdx.Code != http.StatusOK || !strings.Contains(recIdx.Header().Get("Cache-Control"), "no-cache") {
		t.Fatalf("expected no-cache on SPA fallback, got status=%d cc=%q", recIdx.Code, recIdx.Header().Get("Cache-Control"))
	}

	// Hashed Vite assets should be immutable
	recAsset := httptest.NewRecorder()
	srv.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "/assets/bundle-abc123.js", nil))
	if recAsset.Code != http.StatusOK || !strings.Contains(recAsset.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable Cache-Control on /assets/*, got status=%d cc=%q", recAsset.Code, recAsset.Header().Get("Cache-Control"))
	}

	// Direct traversal attempt against handleSPA must be blocked
	recTrav := httptest.NewRecorder()
	reqTrav := httptest.NewRequest(http.MethodGet, "/../secret.txt", nil)
	srv.handleSPA(recTrav, reqTrav)
	if recTrav.Code != http.StatusBadRequest || strings.Contains(recTrav.Body.String(), "TOP-SECRET") {
		t.Fatalf("expected 400 rejecting traversal, got status=%d body=%q", recTrav.Code, recTrav.Body.String())
	}
}

func TestPrometheusMetricsEndpoint(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	enricher := NewCVEEnricher(store)
	enricher.SetGrypeEnabled(false)
	srv := NewServer(store, enricher, "", "")

	// Ingest 1 snapshot via API so karon_snapshots_ingested_total == 1
	snap := model.Snapshot{
		AgentID: "prom-test",
		App:     model.AppMeta{Name: "metrics-app", Environment: "prod"},
		Host:    model.HostInfo{Hostname: "metrics-host", MachineID: "m-prom", OS: "linux", Platform: "vm"},
	}
	raw, _ := json.Marshal(snap)
	recPost := httptest.NewRecorder()
	srv.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(raw)))
	if recPost.Code != http.StatusAccepted {
		t.Fatalf("ingest failed: %d", recPost.Code)
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics: got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, metric := range []string{
		"karon_apps_total ",
		"karon_hosts_total ",
		"karon_eol_processes_total ",
		"karon_kev_vulnerabilities_total ",
		`karon_vulnerabilities_total{severity="CRITICAL"} `,
		"karon_snapshots_ingested_total 1",
	} {
		if !strings.Contains(body, metric) {
			t.Errorf("expected metric %q in /metrics output:\n%s", metric, body)
		}
	}
}

func TestSBOMDeduplicationAndGhostProcessCleanup(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	snap1 := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "shared-agent",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "shared-host", Environment: "prod"},
		Host:          model.HostInfo{Hostname: "vm-01", MachineID: "m-vm-01", OS: "linux", Platform: "vmware"},
		Processes: []model.ProcessInfo{
			{PID: 101, Name: "java", Runtime: "java", RuntimeVersion: "17.0.9", ServedDir: "/opt/app-a", AppName: "app-a"},
			{PID: 202, Name: "node", Runtime: "nodejs", RuntimeVersion: "20.11.0", ServedDir: "/opt/app-b", AppName: "app-b"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1,
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "spring-core", Version: "6.1.0", PURL: "pkg:maven/org.springframework/spring-core@6.1.0",
					Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/opt/app-a"}}},
				{Type: "library", Name: "express", Version: "4.19.2", PURL: "pkg:npm/express@4.19.2",
					Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/opt/app-b"}}},
			},
		},
	}

	if _, err := store.IngestSnapshot(ctx, snap1); err != nil {
		t.Fatalf("ingest snap1: %v", err)
	}
	// Second identical sweep -> raw_sbom_json should be deduplicated to ""
	if _, err := store.IngestSnapshot(ctx, snap1); err != nil {
		t.Fatalf("ingest snap1 duplicate: %v", err)
	}

	rows, err := store.db.QueryContext(ctx, `SELECT raw_sbom_json, sbom_sha256 FROM snapshots ORDER BY id ASC`)
	if err != nil {
		t.Fatal(err)
	}
	var rawJSONs, hashes []string
	for rows.Next() {
		var rj, h string
		_ = rows.Scan(&rj, &h)
		rawJSONs = append(rawJSONs, rj)
		hashes = append(hashes, h)
	}
	rows.Close()
	if len(rawJSONs) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(rawJSONs))
	}
	if rawJSONs[0] == "" || rawJSONs[1] != "" || hashes[0] == "" || hashes[0] != hashes[1] {
		t.Fatalf("expected SHA-256 SBOM deduplication on repeat snapshot: len0=%d len1=%d hash0=%q hash1=%q",
			len(rawJSONs[0]), len(rawJSONs[1]), hashes[0], hashes[1])
	}

	// Third sweep: app-b stopped on vm-01 -> app-b must have 0 ghost processes/components left!
	snap3 := *snap1
	snap3.Processes = []model.ProcessInfo{
		{PID: 101, Name: "java", Runtime: "java", RuntimeVersion: "17.0.9", ServedDir: "/opt/app-a", AppName: "app-a"},
	}
	snap3.SBOM = model.CycloneDXBOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1,
		Components: []model.CycloneDXComponent{
			{Type: "library", Name: "spring-core", Version: "6.1.0", PURL: "pkg:maven/org.springframework/spring-core@6.1.0",
				Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "/opt/app-a"}}},
		},
	}
	if _, err := store.IngestSnapshot(ctx, &snap3); err != nil {
		t.Fatalf("ingest snap3: %v", err)
	}

	detailB, err := store.GetAppDetail(ctx, "app-b::prod")
	if err != nil {
		t.Fatalf("GetAppDetail app-b: %v", err)
	}
	if len(detailB.Processes) != 0 || len(detailB.Components) != 0 {
		t.Fatalf("expected ghost processes & components cleared for stopped app-b, got procs=%d comps=%d",
			len(detailB.Processes), len(detailB.Components))
	}
}

func TestPruneStaleDataPodHostAndSnapshotRetention(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC()

	ingest := func(appName, hostID, platform string, at time.Time) {
		_, err := store.IngestSnapshot(ctx, &model.Snapshot{
			AgentID:     "agent-" + hostID,
			CollectedAt: at,
			App:         model.AppMeta{Name: appName, Environment: "prod"},
			Host:        model.HostInfo{Hostname: hostID, MachineID: hostID, OS: "linux", Platform: platform},
			Processes:   []model.ProcessInfo{{PID: 10, Name: "node", Runtime: "nodejs", RuntimeVersion: "22.0.0"}},
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", hostID, err)
		}
	}

	ingest("ephemeral-svc", "pod-old", "kubernetes", now.Add(-5*time.Hour))
	ingest("live-k8s-svc", "pod-fresh", "kubernetes", now.Add(-10*time.Minute))
	ingest("decomm-vm-svc", "vm-old", "vmware", now.Add(-10*24*time.Hour))
	ingest("active-vm-svc", "vm-fresh", "vmware", now.Add(-20*24*time.Hour))
	ingest("active-vm-svc", "vm-fresh", "vmware", now.Add(-1*time.Hour))

	// Backdate hosts.last_seen_at explicitly (IngestSnapshot stamps now)
	_, _ = store.db.ExecContext(ctx, `UPDATE hosts SET last_seen_at = ? WHERE id = 'pod-old'`, now.Add(-5*time.Hour).Format(time.RFC3339))
	_, _ = store.db.ExecContext(ctx, `UPDATE hosts SET last_seen_at = ? WHERE id = 'vm-old'`, now.Add(-10*24*time.Hour).Format(time.RFC3339))

	res, err := store.PruneStaleData(ctx, 72*time.Hour, 2*time.Hour, 168*time.Hour)
	if err != nil {
		t.Fatalf("PruneStaleData: %v", err)
	}
	if res.PrunedHosts != 2 {
		t.Fatalf("expected 2 pruned hosts (pod-old + vm-old), got %d", res.PrunedHosts)
	}
	if res.PrunedApps != 2 {
		t.Fatalf("expected 2 orphaned apps pruned, got %d", res.PrunedApps)
	}
	if res.PrunedSnapshots < 1 {
		t.Fatalf("expected >=1 old snapshot pruned, got %d", res.PrunedSnapshots)
	}

	hosts, _ := store.ListHosts(ctx, "")
	if len(hosts) != 2 {
		t.Fatalf("expected 2 surviving hosts (pod-fresh + vm-fresh), got %d", len(hosts))
	}

	// Verify active-vm-svc kept its latest snapshot
	var snapCount int
	_ = store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshots WHERE host_id = 'vm-fresh'`).Scan(&snapCount)
	if snapCount != 1 {
		t.Fatalf("expected exactly 1 retained latest snapshot for vm-fresh, got %d", snapCount)
	}
}

func TestCISAKEVTaggingFilterAndSorting(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	_, _ = store.IngestSnapshot(ctx, &model.Snapshot{
		AgentID: "kev-agent",
		App:     model.AppMeta{Name: "payments", Environment: "prod"},
		Host:    model.HostInfo{Hostname: "pay-01", MachineID: "m-pay-01", OS: "linux", Platform: "vm"},
		SBOM: model.CycloneDXBOM{
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
				{Type: "library", Name: "other-lib", Version: "1.0.0", PURL: "pkg:npm/other-lib@1.0.0"},
				{Type: "library", Name: "newly-exploited", Version: "0.9.0", PURL: "pkg:npm/newly-exploited@0.9.0"},
			},
		},
	})

	// Non-KEV CRITICAL (CVSS 10.0)
	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2099-0001", Severity: "CRITICAL", CVSSScore: 10.0, Summary: "Theoretical critical",
		PackageName: "other-lib", InstalledVersion: "1.0.0", PURL: "pkg:npm/other-lib@1.0.0", Source: "osv.dev",
	})
	// Offline curated CISA KEV (Log4Shell, CVSS 9.8) -> auto-tagged is_kev = 1
	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2021-44228", Severity: "CRITICAL", CVSSScore: 9.8, Summary: "Log4Shell",
		PackageName: "log4j-core", InstalledVersion: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Source: "osv.dev",
	})
	// Initially non-KEV HIGH that will be promoted via live CISA feed refresh
	_ = store.UpsertVulnerability(ctx, model.VulnerabilityRecord{
		ID: "CVE-2099-9999", Severity: "HIGH", CVSSScore: 7.5, Summary: "Freshly exploited",
		PackageName: "newly-exploited", InstalledVersion: "0.9.0", PURL: "pkg:npm/newly-exploited@0.9.0", Source: "osv.dev",
	})

	// Mock CISA KEV JSON feed returning CVE-2099-9999 via in-memory RoundTripper
	mockCISAClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"vulnerabilities":[{"cveID":"CVE-2099-9999"}]}`)),
			}, nil
		}),
	}

	store.KEV().feedURL = "https://mock.cisa.local/kev.json"
	if _, err := store.KEV().Refresh(ctx, mockCISAClient); err != nil {
		t.Fatalf("KEV refresh: %v", err)
	}
	if err := store.RefreshKEVFlags(ctx); err != nil {
		t.Fatalf("RefreshKEVFlags: %v", err)
	}

	all, err := store.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 vulns, got %d", len(all))
	}
	// KEVs must sort strictly before non-KEV CRITICAL 10.0!
	if !all[0].IsKEV || !all[1].IsKEV || all[2].IsKEV {
		t.Fatalf("expected KEV vulns sorted first, got order: %s(kev=%v), %s(kev=%v), %s(kev=%v)",
			all[0].ID, all[0].IsKEV, all[1].ID, all[1].IsKEV, all[2].ID, all[2].IsKEV)
	}

	kevOnly, err := store.ListVulnerabilities(ctx, "KEV", "", "")
	if err != nil || len(kevOnly) != 2 {
		t.Fatalf("expected 2 KEV vulns via KEV filter, got %d (err=%v)", len(kevOnly), err)
	}

	ov, err := store.GetOverview(ctx)
	if err != nil || ov.KEVCount != 2 {
		t.Fatalf("expected Overview.KEVCount == 2, got %d (err=%v)", ov.KEVCount, err)
	}

	// Verify executive CSV export includes Critical CVEs, CISA KEV CVEs, and Total CVEs columns
	var csvBuf bytes.Buffer
	if err := store.ExportInventoryCSV(ctx, &csvBuf); err != nil {
		t.Fatalf("ExportInventoryCSV: %v", err)
	}
	if !strings.Contains(csvBuf.String(), "Critical CVEs,CISA KEV CVEs,Total CVEs") {
		t.Fatalf("expected CVE/KEV columns in executive CSV header, got:\n%s", csvBuf.String())
	}
}

func TestConcurrentUncappedOSVSyncAndFreshnessCache(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	store.KEV().feedURL = "" // keep offline

	const totalVulns = 180 // intentionally > old 150 cap

	var detailFetches atomic.Int64
	mockOSVClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var buf bytes.Buffer
			switch {
			case r.URL.Path == "/v1/querybatch":
				var req osvBatchReq
				_ = json.NewDecoder(r.Body).Decode(&req)
				var resp osvBatchResp
				for range req.Queries {
					entry := struct {
						Vulns []struct {
							ID string `json:"id"`
						} `json:"vulns"`
					}{}
					for i := 1; i <= totalVulns; i++ {
						entry.Vulns = append(entry.Vulns, struct {
							ID string `json:"id"`
						}{ID: fmt.Sprintf("GHSA-test-%04d", i)})
					}
					resp.Results = append(resp.Results, entry)
				}
				_ = json.NewEncoder(&buf).Encode(resp)

			case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
				detailFetches.Add(1)
				ghsaID := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
				num := strings.TrimPrefix(ghsaID, "GHSA-test-")
				_ = json.NewEncoder(&buf).Encode(map[string]any{
					"id":      ghsaID,
					"aliases": []string{"CVE-2025-" + num},
					"summary": "Test advisory " + num,
					"database_specific": map[string]string{
						"severity": "HIGH",
					},
				})
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(&buf),
			}, nil
		}),
	}

	_, _ = store.IngestSnapshot(ctx, &model.Snapshot{
		AgentID: "osv-1",
		App:     model.AppMeta{Name: "app-one", Environment: "prod"},
		Host:    model.HostInfo{Hostname: "h1", MachineID: "h1", OS: "linux", Platform: "vm"},
		SBOM: model.CycloneDXBOM{
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "mega-lib", Version: "1.0.0", PURL: "pkg:npm/mega-lib@1.0.0"},
			},
		},
	})

	enricher := NewCVEEnricher(store)
	enricher.SetGrypeEnabled(false)
	enricher.osvBaseURL = "https://mock.osv.local"
	enricher.httpClient = mockOSVClient

	matched, err := enricher.SyncAll(ctx)
	if err != nil {
		t.Fatalf("first SyncAll failed: %v", err)
	}
	if matched != totalVulns {
		t.Fatalf("expected all %d vulns synced without 150 cap, got %d", totalVulns, matched)
	}
	if detailFetches.Load() != totalVulns {
		t.Fatalf("expected %d initial detail fetches, got %d", totalVulns, detailFetches.Load())
	}

	// Add a second app/component with a different PURL matching the same 180 GHSA IDs
	_, _ = store.IngestSnapshot(ctx, &model.Snapshot{
		AgentID: "osv-2",
		App:     model.AppMeta{Name: "app-two", Environment: "prod"},
		Host:    model.HostInfo{Hostname: "h2", MachineID: "h2", OS: "linux", Platform: "vm"},
		SBOM: model.CycloneDXBOM{
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "mega-lib", Version: "1.0.1", PURL: "pkg:npm/mega-lib@1.0.1"},
			},
		},
	})

	beforeSecondSync := detailFetches.Load()
	if _, err := enricher.SyncAll(ctx); err != nil {
		t.Fatalf("second SyncAll failed: %v", err)
	}
	if detailFetches.Load() != beforeSecondSync {
		t.Fatalf("expected 0 redundant /v1/vulns HTTP fetches on cached GHSA aliases, got %d",
			detailFetches.Load()-beforeSecondSync)
	}

	vulnsApp2, err := store.ListVulnerabilities(ctx, "", "", "app-two::prod")
	if err != nil || len(vulnsApp2) != totalVulns {
		t.Fatalf("expected app-two linked to all %d cached CVEs, got %d (err=%v)", totalVulns, len(vulnsApp2), err)
	}
}

func TestComponentsPaginationAndAlertWebhook(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	_, _ = store.IngestSnapshot(ctx, &model.Snapshot{
		AgentID: "page-agent",
		App:     model.AppMeta{Name: "shop-api", Environment: "prod", Team: "retail-core"},
		Host:    model.HostInfo{Hostname: "shop-01", MachineID: "shop-01", OS: "linux", Platform: "kubernetes"},
		SBOM: model.CycloneDXBOM{
			Components: []model.CycloneDXComponent{
				{Type: "library", Name: "alpha", Version: "1.0.0", PURL: "pkg:npm/alpha@1.0.0"},
				{Type: "library", Name: "beta", Version: "1.0.0", PURL: "pkg:npm/beta@1.0.0"},
				{Type: "library", Name: "gamma", Version: "1.0.0", PURL: "pkg:npm/gamma@1.0.0"},
				{Type: "library", Name: "delta", Version: "1.0.0", PURL: "pkg:npm/delta@1.0.0"},
			},
		},
	})

	srv := NewServer(store, NewCVEEnricher(store), "", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/components?limit=2&offset=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("paginated components returned %d", rec.Code)
	}
	var page []ComponentView
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page) != 2 || page[0].Name != "beta" || page[1].Name != "delta" {
		t.Fatalf("unexpected page slice (alphabetical alpha,beta,delta,gamma -> offset 1 limit 2): %+v", page)
	}

	// Webhook alerting test (deliver CRITICAL + KEV once, ignore MEDIUM, deduplicate second call)
	var received []WebhookPayload
	notifier := NewAlertNotifier("https://hooks.mock.local/karon")
	notifier.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var p WebhookPayload
			if err := json.NewDecoder(r.Body).Decode(&p); err == nil {
				received = append(received, p)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}),
	}

	sampleVulns := []VulnerabilitySummary{
		{
			ID: "CVE-2021-44228", Severity: "CRITICAL", CVSSScore: 10.0, IsKEV: true, Summary: "Log4Shell",
			BlastRadius: []VulnImpactTarget{{AppName: "shop-api", Environment: "prod", Team: "retail-core", FixedVersion: "2.17.1"}},
		},
		{
			ID: "CVE-2024-11111", Severity: "MEDIUM", CVSSScore: 5.3, IsKEV: false, Summary: "Minor issue",
		},
	}

	sent1, err := notifier.NotifyNewCriticalOrKEV(ctx, sampleVulns)
	if err != nil || sent1 != 1 {
		t.Fatalf("expected 1 CRITICAL/KEV finding alerted, got sent=%d err=%v", sent1, err)
	}
	if len(received) != 1 || received[0].KEVCount != 1 || !strings.Contains(received[0].Text, "CVE-2021-44228") {
		t.Fatalf("unexpected webhook payload: %+v", received)
	}

	// Second call with same findings must deduplicate to 0 HTTP requests
	sent2, err := notifier.NotifyNewCriticalOrKEV(ctx, sampleVulns)
	if err != nil || sent2 != 0 || len(received) != 1 {
		t.Fatalf("expected deduplicated second alert to send 0 requests, got sent=%d total=%d", sent2, len(received))
	}
}
