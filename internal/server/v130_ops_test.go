package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

type v130RoundTripFunc func(*http.Request) (*http.Response, error)

func (f v130RoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestMutableContainerTagPolicyLiveAndCandidate(t *testing.T) {
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	unsigned := false
	signed := true
	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "gke-node-1",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "gke-cluster", Environment: "prod", Team: "platform"},
		Host:          model.HostInfo{Hostname: "gke-node-1", MachineID: "k8s-node/gke-node-1", OS: "linux", Platform: "kubernetes"},
		Processes: []model.ProcessInfo{
			{PID: 10, Name: "node", Runtime: "nodejs", RuntimeVersion: "22.11.0", ServedDir: "/app", AppName: "bad-latest-svc", ImageSpec: "node:latest", ImageSigned: &unsigned},
			{PID: 11, Name: "python3", Runtime: "python", RuntimeVersion: "3.12.8", ServedDir: "/srv", AppName: "pinned-svc", ImageSpec: "ghcr.io/acme/pinned:1.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", ImageSigned: &signed},
		},
	}
	if _, err := store.IngestSnapshot(ctx, snap); err != nil {
		t.Fatalf("IngestSnapshot: %v", err)
	}

	report, err := store.EvaluatePolicies(ctx, DefaultPolicyRules(), "defaults", "", "high")
	if err != nil {
		t.Fatalf("EvaluatePolicies: %v", err)
	}
	foundRule := false
	for _, r := range report.Results {
		if r.Rule.ID == "no-mutable-container-tags" {
			foundRule = true
			if r.Status != "FAIL" || r.ViolationCount != 1 || r.Violations[0].AppName != "bad-latest-svc" {
				t.Fatalf("expected 1 violation for bad-latest-svc, got status=%s violations=%+v", r.Status, r.Violations)
			}
		}
	}
	if !foundRule {
		t.Fatal("expected built-in no-mutable-container-tags policy rule")
	}

	// Verify candidate CI gate also catches mutable :latest images
	candReport, err := store.EvaluateCandidateSnapshot(ctx, DefaultPolicyRules(), "ci", &model.Snapshot{
		App:       model.AppMeta{Name: "ci-cand", Environment: "prod", Team: "checkout"},
		Processes: []model.ProcessInfo{{Name: "api", Runtime: "go", RuntimeVersion: "1.24.0", ImageSpec: "ghcr.io/acme/api:latest"}},
	}, "high")
	if err != nil {
		t.Fatalf("EvaluateCandidateSnapshot: %v", err)
	}
	if candReport.OverallStatus != "FAIL" {
		t.Fatalf("expected CI gate FAIL on :latest image, got %+v", candReport)
	}
}

func TestDriftAndExpiryAlertsWithCooldownAndScheduledSyncs(t *testing.T) {
	ctx := context.Background()

	var received []OperationalAlertPayload
	var webhookHits atomic.Int32

	baseNow := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	curNow := baseNow

	notifier := NewAlertNotifier("https://hooks.example.org/services/T00/B00/XXX")
	notifier.httpClient = &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			var p OperationalAlertPayload
			if err := json.NewDecoder(r.Body).Decode(&p); err == nil {
				received = append(received, p)
			}
			webhookHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	notifier.SetCooldown(2 * time.Hour)
	notifier.nowFunc = func() time.Time { return curNow }

	snap := &model.Snapshot{
		AgentID: "agent-prod-01",
		App:     model.AppMeta{Name: "checkout-api", Environment: "prod", Team: "retail"},
		Host:    model.HostInfo{Hostname: "web-prod-01", MachineID: "web-prod-01"},
		Processes: []model.ProcessInfo{
			{PID: 42, Name: "python3", Runtime: "python", RuntimeVersion: "3.11.0", ServedDir: "/tmp/rogue", IsUnmapped: true},
		},
		TLSCerts: []model.TLSCertInfo{
			{Port: 443, Source: "nginx-config", SubjectCN: "checkout.karon.sh", NotAfter: "2026-12-25T00:00:00Z", DaysUntilExpiry: 8},
			{Port: 8443, Source: "nginx-config", SubjectCN: "healthy.karon.sh", NotAfter: "2027-06-01T00:00:00Z", DaysUntilExpiry: 165},
		},
	}

	// Agent mTLS client cert expiring in 10 days (<= 30d threshold)
	mtlsExp := baseNow.Add(10 * 24 * time.Hour)
	alerts := EvaluateSnapshotAlerts(snap, "agent-prod-01.karon.internal", mtlsExp, baseNow)
	if len(alerts) != 3 {
		t.Fatalf("expected 3 operational alerts (shadow + tls<=14d + mtls<=30d), got %d: %+v", len(alerts), alerts)
	}

	// 1st delivery succeeds with all 3 alerts
	sent1, err := notifier.NotifyOperationalAlerts(ctx, alerts)
	if err != nil || sent1 != 3 || webhookHits.Load() != 1 {
		t.Fatalf("1st delivery failed: sent=%d err=%v hits=%d", sent1, err, webhookHits.Load())
	}
	if len(received) != 1 || received[0].Event != "karon.drift.alert" || received[0].Count != 3 {
		t.Fatalf("unexpected webhook payload: %+v", received)
	}

	// 2nd delivery within 2h cooldown is deduplicated (0 alerts sent)
	curNow = baseNow.Add(30 * time.Minute)
	sent2, err := notifier.NotifyOperationalAlerts(ctx, alerts)
	if err != nil || sent2 != 0 || webhookHits.Load() != 1 {
		t.Fatalf("expected deduplication within cooldown, got sent=%d err=%v hits=%d", sent2, err, webhookHits.Load())
	}

	// 3rd delivery after 2h cooldown expires re-notifies
	curNow = baseNow.Add(3 * time.Hour)
	sent3, err := notifier.NotifyOperationalAlerts(ctx, alerts)
	if err != nil || sent3 != 3 || webhookHits.Load() != 2 {
		t.Fatalf("expected re-notification after cooldown, got sent=%d err=%v hits=%d", sent3, err, webhookHits.Load())
	}

	// Verify RunScheduledDXSync and RunScheduledServiceNowSync acquire advisory lock & handle unconfigured safely
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	if _, err := store.IngestSnapshot(ctx, snap); err != nil {
		t.Fatalf("IngestSnapshot: %v", err)
	}

	if _, ran, err := store.RunScheduledDXSync(ctx, DXConfig{}); err != nil || ran {
		t.Fatalf("expected unconfigured DX sync to skip cleanly, ran=%v err=%v", ran, err)
	}
	if _, ran, err := store.RunScheduledServiceNowSync(ctx, ServiceNowConfig{}); err != nil || ran {
		t.Fatalf("expected unconfigured ServiceNow sync to skip cleanly, ran=%v err=%v", ran, err)
	}
	// Configured endpoints acquire HA advisory lock (ran=true) and respect SSRF/network checks cleanly
	_, ranDX, _ := store.RunScheduledDXSync(ctx, DXConfig{BaseURL: "https://127.0.0.1:1", APIToken: "tok"})
	if !ranDX {
		t.Fatal("expected RunScheduledDXSync to acquire advisory lock and run")
	}
	_, ranSnow, _ := store.RunScheduledServiceNowSync(ctx, ServiceNowConfig{InstanceURL: "https://127.0.0.1:1", Username: "u", Password: "p"})
	if !ranSnow {
		t.Fatal("expected RunScheduledServiceNowSync to acquire advisory lock and run")
	}
}
