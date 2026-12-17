package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBackendInfrastructureEOLAndLiveAPIRefresh(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		rt, ver, wantStatus string
	}{
		{"postgres", "12.18", "eol"},
		{"postgres", "16.4", "supported"},
		{"kafka", "3.7.0", "eol"},
		{"kafka", "4.0.0", "supported"},
		{"rabbitmq", "3.12.14", "eol"},
		{"rabbitmq", "4.0.2", "supported"},
		{"redis", "6.0.20", "eol"},
		{"valkey", "8.0.1", "supported"},
		{"mongodb", "5.0.28", "eol"},
		{"elasticsearch", "7.17.21", "eol"},
		{"opensearch", "2.19.0", "supported"},
		{"etcd", "3.4.30", "eol"},
		{"kubernetes", "1.30.5", "eol"},
		{"kubernetes", "1.36.6", "supported"},
		{"vault", "1.15.6", "eol"},
		{"keycloak", "24.0.5", "eol"},
	}
	for _, tc := range cases {
		info := EvaluateRuntimeEOL(tc.rt, tc.ver, now)
		if info.Status != tc.wantStatus {
			t.Errorf("EvaluateRuntimeEOL(%q, %q) = %+v, want status %q", tc.rt, tc.ver, info, tc.wantStatus)
		}
	}

	// Verify live endoflife.date API refresh updates catalog safely via in-memory mock transport
	mockClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/apache-kafka.json") {
				body := `[{"cycle":"4.1","eol":"2029-12-31"},{"cycle":"3.7","eol":"2025-03-31"}]`
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			}
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}),
	}
	updated, err := RefreshEOLCatalogFromAPI(context.Background(), "https://endoflife.date/api", []string{"kafka"}, mockClient)
	if err != nil || updated != 1 {
		t.Fatalf("RefreshEOLCatalogFromAPI failed: updated=%d err=%v", updated, err)
	}
	refreshed := EvaluateRuntimeEOL("kafka", "4.1.0", now)
	if refreshed.Status != "supported" || refreshed.LatestCycle != "4.1" {
		t.Fatalf("expected refreshed kafka 4.1 supported, got %+v", refreshed)
	}
}
