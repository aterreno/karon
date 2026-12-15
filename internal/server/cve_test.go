package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aterreno/karon/internal/model"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCVEEnricherOSVBatchAndBlastRadius(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	ctx := context.Background()

	// Ingest two different apps sharing the vulnerable lodash@4.17.20 library
	for _, appName := range []string{"web-portal", "mobile-bff"} {
		snap := &model.Snapshot{
			SchemaVersion: "1.0",
			AgentID:       "agent-" + appName,
			CollectedAt:   time.Now().UTC(),
			App:           model.AppMeta{Name: appName, Environment: "prod", Team: "digital"},
			Host:          model.HostInfo{Hostname: appName + "-01", MachineID: "m-" + appName, OS: "linux", OSName: "Ubuntu", OSVersion: "22.04", Platform: "kubernetes"},
			Processes: []model.ProcessInfo{
				{PID: 10, Name: "node", Runtime: "nodejs", RuntimeVersion: "20.11.0", ServedDir: "/srv/" + appName},
			},
			SBOM: model.CycloneDXBOM{
				BOMFormat:   "CycloneDX",
				SpecVersion: "1.5",
				Version:     1,
				Components: []model.CycloneDXComponent{
					{
						Type:    "library",
						Name:    "lodash",
						Version: "4.17.20",
						PURL:    "pkg:npm/lodash@4.17.20",
						Properties: []model.CycloneDXProperty{
							{Name: "karon:ecosystem", Value: "npm"},
							{Name: "karon:source_dir", Value: "/srv/" + appName},
						},
					},
				},
			},
		}
		if _, err := store.IngestSnapshot(ctx, snap); err != nil {
			t.Fatalf("ingest %s: %v", appName, err)
		}
	}

	enricher := NewCVEEnricher(store)
	enricher.osvBaseURL = "https://mock.osv.local"
	enricher.httpClient = &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.URL.Path == "/v1/querybatch":
				resp := osvBatchResp{
					Results: []struct {
						Vulns []struct {
							ID string `json:"id"`
						} `json:"vulns"`
					}{
						{Vulns: []struct {
							ID string `json:"id"`
						}{{ID: "GHSA-35jh-r3h4-6jhm"}}},
					},
				}
				b, _ := json.Marshal(resp)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(b)), Header: make(http.Header)}, nil

			case strings.HasPrefix(r.URL.Path, "/v1/vulns/GHSA-35jh-r3h4-6jhm"):
				payload := `{
					"id": "GHSA-35jh-r3h4-6jhm",
					"aliases": ["CVE-2021-23337"],
					"summary": "Command Injection in lodash",
					"details": "Lodash versions prior to 4.17.21 are vulnerable to Command Injection via template.",
					"published": "2021-02-15T13:15:00Z",
					"database_specific": { "severity": "HIGH" },
					"references": [{ "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337" }],
					"affected": [{ "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "4.17.21" }] }] }]
				}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header)}, nil
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("not found")), Header: make(http.Header)}, nil
			}
		}),
	}

	matched, err := enricher.SyncAll(ctx)
	if err != nil {
		t.Fatalf("SyncAll failed: %v", err)
	}
	if matched != 1 {
		t.Fatalf("expected 1 matched PURL-vuln link, got %d", matched)
	}

	vulns, err := store.ListVulnerabilities(ctx, "HIGH", "lodash", "")
	if err != nil {
		t.Fatalf("ListVulnerabilities: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(vulns))
	}
	v := vulns[0]
	// Should promote CVE alias as primary ID!
	if v.ID != "CVE-2021-23337" {
		t.Fatalf("expected promoted CVE-2021-23337, got %q", v.ID)
	}
	if v.AffectedApps != 2 || v.AffectedHosts != 2 || len(v.BlastRadius) != 2 {
		t.Fatalf("expected blast radius across 2 apps/hosts, got apps=%d hosts=%d targets=%d",
			v.AffectedApps, v.AffectedHosts, len(v.BlastRadius))
	}
	if v.BlastRadius[0].FixedVersion != "4.17.21" {
		t.Fatalf("expected fixed version 4.17.21, got %q", v.BlastRadius[0].FixedVersion)
	}
}

func TestNormalizeSeverity(t *testing.T) {
	cases := []struct {
		raw   string
		score float64
		want  string
	}{
		{"CRITICAL", 0, "CRITICAL"},
		{"MODERATE", 0, "MEDIUM"},
		{"", 9.8, "CRITICAL"},
		{"", 7.5, "HIGH"},
		{"", 5.0, "MEDIUM"},
		{"", 2.1, "LOW"},
	}
	for _, tc := range cases {
		if got := normalizeSeverity(tc.raw, tc.score); got != tc.want {
			t.Errorf("normalizeSeverity(%q, %.1f) = %q, want %q", tc.raw, tc.score, got, tc.want)
		}
	}
}

func TestParseGrypeJSONAndToggle(t *testing.T) {
	sample := `{
		"matches": [
			{
				"vulnerability": {
					"id": "CVE-2023-38545",
					"severity": "Critical",
					"description": "SOCKS5 heap buffer overflow in curl",
					"urls": ["https://nvd.nist.gov/vuln/detail/CVE-2023-38545"],
					"fix": { "versions": ["8.4.0-r0"] },
					"cvss": [{ "metrics": { "baseScore": 9.8 } }]
				},
				"artifact": {
					"name": "curl",
					"version": "8.3.0-r0",
					"purl": "pkg:apk/alpine/curl@8.3.0-r0",
					"type": "apk"
				}
			}
		]
	}`

	recs, err := parseGrypeJSON([]byte(sample))
	if err != nil {
		t.Fatalf("parseGrypeJSON: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 grype record, got %d", len(recs))
	}
	r := recs[0]
	if r.ID != "CVE-2023-38545" || r.Severity != "CRITICAL" || r.CVSSScore != 9.8 || r.FixedVersion != "8.4.0-r0" || r.Source != "grype" {
		t.Fatalf("unexpected parsed grype record: %+v", r)
	}

	// Verify SetGrypeEnabled cleanly toggles Status().GrypeAvailable
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	e := NewCVEEnricher(store)
	e.grypeAvailable = true
	if !e.Status().GrypeAvailable {
		t.Fatal("expected GrypeAvailable=true by default when installed")
	}
	e.SetGrypeEnabled(false)
	if e.Status().GrypeAvailable {
		t.Fatal("expected GrypeAvailable=false after SetGrypeEnabled(false)")
	}
}

func TestIngestServerlessNoPhantomParentApp(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	snap := &model.Snapshot{
		SchemaVersion: "1.0",
		AgentID:       "karon-aws-lambda-test",
		CollectedAt:   time.Now().UTC(),
		App:           model.AppMeta{Name: "aws-commerce-lambdas", Environment: "prod", Team: "commerce"},
		Host:          model.HostInfo{Hostname: "aws-lambda-eu-west-2", MachineID: "aws-lambda-eu-west-2", OS: "linux", Platform: "aws-lambda"},
		Processes: []model.ProcessInfo{
			{PID: 1, Name: "checkout-webhooks", AppName: "checkout-webhooks", Runtime: "nodejs", RuntimeVersion: "18", ServedDir: "arn:aws:lambda:eu-west-2:123:function:checkout-webhooks"},
			{PID: 2, Name: "invoice-pdf-gen", AppName: "invoice-pdf-gen", Runtime: "python", RuntimeVersion: "3.8", ServedDir: "arn:aws:lambda:eu-west-2:123:function:invoice-pdf-gen"},
		},
		SBOM: model.CycloneDXBOM{
			BOMFormat:   "CycloneDX",
			SpecVersion: "1.5",
			Version:     1,
			Components: []model.CycloneDXComponent{
				{
					Type:       "application",
					Name:       "checkout-webhooks",
					Version:    "nodejs18.x",
					PURL:       "pkg:generic/aws-lambda/checkout-webhooks@nodejs18.x",
					Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "arn:aws:lambda:eu-west-2:123:function:checkout-webhooks"}},
				},
				{
					Type:       "application",
					Name:       "invoice-pdf-gen",
					Version:    "python3.8",
					PURL:       "pkg:generic/aws-lambda/invoice-pdf-gen@python3.8",
					Properties: []model.CycloneDXProperty{{Name: "karon:source_dir", Value: "arn:aws:lambda:eu-west-2:123:function:invoice-pdf-gen"}},
				},
			},
		},
	}

	if _, err := store.IngestSnapshot(ctx, snap); err != nil {
		t.Fatalf("IngestSnapshot: %v", err)
	}
	apps, err := store.ListApps(ctx, "", "", "")
	if err != nil {
		t.Fatalf("ListApps: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("expected exactly 2 child apps and ZERO phantom parent app, got %d: %+v", len(apps), apps)
	}
	for _, a := range apps {
		if a.Name == "aws-commerce-lambdas" {
			t.Fatalf("phantom parent app aws-commerce-lambdas should not be persisted when all processes/components map to child apps")
		}
		if a.HostCount == 0 || a.ProcessCount == 0 || a.ComponentCount == 0 {
			t.Fatalf("expected non-zero counts for child app %s, got %+v", a.Name, a)
		}
	}
}
