package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCollectGCPServerless(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-gcp-tok" {
			t.Errorf("missing GCP Bearer token on %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/projects/acme-prod/locations/europe-west2/functions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"functions": []map[string]any{
					{
						"name":        "projects/acme-prod/locations/europe-west2/functions/invoice-pdf-gen",
						"state":       "ACTIVE",
						"environment": "GEN_2",
						"updateTime":  "2022-04-12T10:00:00Z",
						"buildConfig": map[string]any{
							"runtime":    "python39",
							"entryPoint": "generate_pdf",
						},
						"serviceConfig": map[string]any{
							"uri":             "https://invoice-pdf-gen-abc.a.run.app",
							"availableMemory": "512M",
						},
					},
				},
			})
		case "/v2/projects/acme-prod/locations/europe-west2/services":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"services": []map[string]any{
					{
						"name":                "projects/acme-prod/locations/europe-west2/services/catalog-edge",
						"uri":                 "https://catalog-edge-xyz.a.run.app",
						"updateTime":          "2025-11-01T15:30:00Z",
						"latestReadyRevision": "projects/acme-prod/locations/europe-west2/services/catalog-edge/revisions/catalog-edge-00014",
						"template": map[string]any{
							"containers": []map[string]any{
								{"image": "europe-west2-docker.pkg.dev/acme-prod/apps/catalog-edge:2.4.1"},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	mockClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	snap, err := collectGCPServerlessWithClient(context.Background(), GCPServerlessTarget{
		Project:     "acme-prod",
		Region:      "europe-west2",
		AccessToken: "test-gcp-tok",
	}, "0.2.0", mockClient, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("collectGCPServerlessWithClient failed: %v", err)
	}

	if snap.Host.Platform != "gcp-serverless" {
		t.Errorf("platform = %q, want gcp-serverless", snap.Host.Platform)
	}
	if len(snap.Processes) != 2 {
		t.Fatalf("expected 2 GCP serverless workloads (1 Function + 1 Cloud Run), got %d", len(snap.Processes))
	}
	if snap.Processes[0].Runtime != "python" || snap.Processes[0].RuntimeVersion != "3.9" {
		t.Errorf("unexpected GCF runtime: %s %s", snap.Processes[0].Runtime, snap.Processes[0].RuntimeVersion)
	}
	if snap.Processes[1].Framework != "Google Cloud Run" || snap.Processes[1].RuntimeVersion != "2.4.1" {
		t.Errorf("unexpected Cloud Run process: %+v", snap.Processes[1])
	}
	if len(snap.SBOM.Components) < 2 {
		t.Errorf("expected at least 2 SBOM components, got %d", len(snap.SBOM.Components))
	}
}

func TestCollectAzureFunctions(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-az-tok" {
			t.Errorf("missing Azure Bearer token on %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/subscriptions/00001111-2222-3333-4444-555566667777/providers/Microsoft.Web/sites" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value": []map[string]any{
				{
					"id":       "/subscriptions/00001111-2222-3333-4444-555566667777/resourceGroups/rg-billing/providers/Microsoft.Web/sites/func-invoice-sync",
					"name":     "func-invoice-sync",
					"kind":     "functionapp,linux",
					"location": "UK South",
					"properties": map[string]any{
						"state":               "Running",
						"defaultHostName":     "func-invoice-sync.azurewebsites.net",
						"lastModifiedTimeUtc": "2022-08-19T11:15:00Z",
						"siteConfig": map[string]any{
							"linuxFxVersion": "DOTNET-ISOLATED|6.0",
						},
					},
				},
				{
					"id":       "/subscriptions/00001111-2222-3333-4444-555566667777/resourceGroups/rg-digital/providers/Microsoft.Web/sites/func-stock-alerts",
					"name":     "func-stock-alerts",
					"kind":     "functionapp,linux",
					"location": "UK South",
					"properties": map[string]any{
						"state":               "Running",
						"defaultHostName":     "func-stock-alerts.azurewebsites.net",
						"lastModifiedTimeUtc": "2023-03-01T09:00:00Z",
						"siteConfig": map[string]any{
							"linuxFxVersion": "NODE|18-lts",
						},
					},
				},
			},
		})
	})

	mockClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	snap, err := collectAzureFunctionsWithClient(context.Background(), AzureFunctionsTarget{
		SubscriptionID: "00001111-2222-3333-4444-555566667777",
		AccessToken:    "test-az-tok",
	}, "0.2.0", mockClient, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("collectAzureFunctionsWithClient failed: %v", err)
	}

	if snap.Host.Platform != "azure-functions" {
		t.Errorf("platform = %q, want azure-functions", snap.Host.Platform)
	}
	if len(snap.Processes) != 2 {
		t.Fatalf("expected 2 Azure Function apps, got %d", len(snap.Processes))
	}
	if snap.Processes[0].Runtime != "dotnet" || snap.Processes[0].RuntimeVersion != "6.0" {
		t.Errorf("unexpected azure[0] runtime: %s %s", snap.Processes[0].Runtime, snap.Processes[0].RuntimeVersion)
	}
	if snap.Processes[1].Runtime != "nodejs" || snap.Processes[1].RuntimeVersion != "18" {
		t.Errorf("unexpected azure[1] runtime: %s %s", snap.Processes[1].Runtime, snap.Processes[1].RuntimeVersion)
	}
	if snap.Processes[0].Framework != "Azure Functions" {
		t.Errorf("framework = %q, want Azure Functions", snap.Processes[0].Framework)
	}
}
