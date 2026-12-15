package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

func TestRenovateConfigAndClaudeCopilotFixPrompts(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// 1. GET /api/v1/apps/{id}/renovate returns drop-in valid renovate.json
	recRen := httptest.NewRecorder()
	srv.ServeHTTP(recRen, httptest.NewRequest(http.MethodGet, "/api/v1/apps/warehouse-erp-legacy::prod/renovate?download=1", nil))
	if recRen.Code != http.StatusOK {
		t.Fatalf("GET renovate returned %d: %s", recRen.Code, recRen.Body.String())
	}
	if !strings.Contains(recRen.Header().Get("Content-Disposition"), "renovate.json") {
		t.Fatalf("expected renovate.json download header, got %q", recRen.Header().Get("Content-Disposition"))
	}
	var renCfg RenovateConfig
	if err := json.Unmarshal(recRen.Body.Bytes(), &renCfg); err != nil {
		t.Fatalf("invalid renovate.json: %v", err)
	}
	if renCfg.Schema != "https://docs.renovatebot.com/renovate-schema.json" || len(renCfg.PackageRules) < 4 {
		t.Fatalf("unexpected renovate config: %+v", renCfg)
	}
	foundLog4jP0, foundAGPLBlock := false, false
	for _, r := range renCfg.PackageRules {
		for _, pkg := range r.MatchPackageNames {
			if pkg == "org.apache.logging.log4j:log4j-core" && r.PRPriority == 100 && r.AllowedVersions == ">=2.17.1" {
				foundLog4jP0 = true
			}
			if pkg == "com.itextpdf:itextpdf" && r.Enabled != nil && !*r.Enabled {
				foundAGPLBlock = true
			}
		}
	}
	if !foundLog4jP0 || !foundAGPLBlock {
		t.Fatalf("expected Log4j P0 rule and AGPL guardrail in renovate.json:\n%s", recRen.Body.String())
	}

	// 2. GET /api/v1/apps/{id}/ai-prompts returns grounded Claude Code & GitHub Copilot prompts (zero IPs/cmdlines)
	recAI := httptest.NewRecorder()
	srv.ServeHTTP(recAI, httptest.NewRequest(http.MethodGet, "/api/v1/apps/warehouse-erp-legacy::prod/ai-prompts", nil))
	if recAI.Code != http.StatusOK {
		t.Fatalf("GET ai-prompts returned %d: %s", recAI.Code, recAI.Body.String())
	}
	var kit AIFixKit
	if err := json.Unmarshal(recAI.Body.Bytes(), &kit); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<context>", "<tasks>", "CVE-2021-44228", "2.17.1", "pdfbox", "5005"} {
		if !strings.Contains(kit.ClaudeCodePrompt, want) {
			t.Errorf("ClaudeCodePrompt missing %q:\n%s", want, kit.ClaudeCodePrompt)
		}
	}
	if !strings.Contains(kit.CopilotPrompt, "@workspace") || !strings.Contains(kit.CopilotPrompt, "CVE-2021-44228") {
		t.Errorf("CopilotPrompt missing expected content:\n%s", kit.CopilotPrompt)
	}
	if strings.Contains(kit.ClaudeCodePrompt, "10.120.4.22") || strings.Contains(kit.ClaudeCodePrompt, "bootstrap.jar") {
		t.Fatalf("AI prompts must never leak raw host IPs or process cmdlines")
	}

	// 3. OpenVEX not_affected CVE on loyalty-bff-api::staging is excluded from AI fix kit
	recVEX := httptest.NewRecorder()
	srv.ServeHTTP(recVEX, httptest.NewRequest(http.MethodGet, "/api/v1/apps/loyalty-bff-api::staging/ai-prompts", nil))
	var stgKit AIFixKit
	_ = json.Unmarshal(recVEX.Body.Bytes(), &stgKit)
	if stgKit.VEXSkippedCount < 1 || strings.Contains(stgKit.ClaudeCodePrompt, "CVE-2023-45857") {
		t.Fatalf("expected OpenVEX not_affected CVE-2023-45857 skipped in AI prompt, got skipped=%d", stgKit.VEXSkippedCount)
	}
}

func TestProductionSecurityHardeningRBACBoundsAndPrune(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := SeedDemoData(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, NewCVEEnricher(store), "", "")

	// 1. Security Headers (CSP, Permissions-Policy, conditional HSTS)
	reqHTTPS := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	reqHTTPS.Header.Set("X-Forwarded-Proto", "https")
	recHdr := httptest.NewRecorder()
	srv.ServeHTTP(recHdr, reqHTTPS)
	if recHdr.Header().Get("Content-Security-Policy") == "" ||
		recHdr.Header().Get("Permissions-Policy") == "" ||
		recHdr.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("missing production security headers: %+v", recHdr.Header())
	}

	// 2. Cross-team RBAC enforcement across ALL app subresources & DELETE /vex/{id}
	for _, path := range []string{
		"/api/v1/apps/warehouse-erp-legacy::prod/sbom",
		"/api/v1/apps/warehouse-erp-legacy::prod/remediation",
		"/api/v1/apps/warehouse-erp-legacy::prod/backstage",
		"/api/v1/apps/warehouse-erp-legacy::prod/renovate",
		"/api/v1/apps/warehouse-erp-legacy::prod/ai-prompts",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("RBAC leak on %s: expected 403 for team:fulfilment-eng, got %d", path, rec.Code)
		}
	}

	// Verify own-team access succeeds
	reqOwn := httptest.NewRequest(http.MethodGet, "/api/v1/apps/order-fulfilment-api::prod/ai-prompts", nil)
	reqOwn.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recOwn := httptest.NewRecorder()
	srv.ServeHTTP(recOwn, reqOwn)
	if recOwn.Code != http.StatusOK {
		t.Fatalf("expected 200 on own team ai-prompts, got %d", recOwn.Code)
	}

	// Verify cross-team DELETE /api/v1/vex/{id} is blocked with 403!
	vexItems, _ := store.ListVEXStatements(context.Background(), "checkout-gateway::prod")
	if len(vexItems) == 0 {
		t.Fatal("expected seeded VEX on checkout-gateway::prod")
	}
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/vex/"+strconv.FormatInt(vexItems[0].ID, 10), nil)
	reqDel.Header.Set("X-Karon-Demo-Role", "team:fulfilment-eng")
	recDel := httptest.NewRecorder()
	srv.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusForbidden {
		t.Fatalf("RBAC leak: cross-team DELETE /api/v1/vex returned %d, want 403", recDel.Code)
	}

	// 3. Anti-DoS snapshot cardinality limit -> 413 Request Entity Too Large
	hugeSnap := model.Snapshot{
		App:       model.AppMeta{Name: "dos-test", Environment: "prod"},
		Host:      model.HostInfo{Hostname: "dos-host", MachineID: "dos-1"},
		Processes: make([]model.ProcessInfo, maxProcessesPerSnapshot+1),
	}
	rawHuge, _ := json.Marshal(hugeSnap)
	recDoS := httptest.NewRecorder()
	srv.ServeHTTP(recDoS, httptest.NewRequest(http.MethodPost, "/api/v1/snapshots", bytes.NewReader(rawHuge)))
	if recDoS.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized process count, got %d", recDoS.Code)
	}

	// 4. SSRF URL scheme guard
	if err := validateHTTPURL("file:///etc/passwd"); err == nil {
		t.Fatal("expected validateHTTPURL to reject file:// scheme")
	}
	if err := validateHTTPURL("gopher://127.0.0.1:6379/"); err == nil {
		t.Fatal("expected validateHTTPURL to reject gopher:// scheme")
	}
	if err := validateHTTPURL("https://hooks.slack.com/services/A/B/C"); err != nil {
		t.Fatalf("expected valid https URL accepted, got %v", err)
	}

	// 5. PruneStaleData cleans up orphaned service_edges, security_findings, and ancient change_events
	oldTS := time.Now().UTC().Add(-100 * 24 * time.Hour).Format(time.RFC3339)
	_, _ = store.exec(context.Background(), `UPDATE hosts SET last_seen_at = ? WHERE id = 'vmw-erp-prod-01'`, oldTS)
	_, _ = store.exec(context.Background(), `INSERT INTO change_events (occurred_at, app_id, app_name, host_id, hostname, event_type, severity, summary, details) VALUES (?, 'old::prod', 'old', 'old-h', 'old-h', 'process_added', 'info', 'ancient', '')`, oldTS)
	if _, err := store.PruneStaleData(context.Background(), 72*time.Hour, 2*time.Hour, 168*time.Hour); err != nil {
		t.Fatalf("PruneStaleData: %v", err)
	}
	var orphanEdges, orphanFindings, ancientEvents int
	_ = store.queryRow(context.Background(), `SELECT COUNT(*) FROM service_edges WHERE source_host_id = 'vmw-erp-prod-01'`).Scan(&orphanEdges)
	_ = store.queryRow(context.Background(), `SELECT COUNT(*) FROM security_findings WHERE host_id = 'vmw-erp-prod-01'`).Scan(&orphanFindings)
	_ = store.queryRow(context.Background(), `SELECT COUNT(*) FROM change_events WHERE summary = 'ancient'`).Scan(&ancientEvents)
	if orphanEdges != 0 || orphanFindings != 0 || ancientEvents != 0 {
		t.Fatalf("expected PruneStaleData to clean orphans: edges=%d findings=%d ancientEvents=%d",
			orphanEdges, orphanFindings, ancientEvents)
	}
}
