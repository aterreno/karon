package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestTeamsJiraAndPagerDutyConnectors(t *testing.T) {
	ctx := context.Background()
	store, err := OpenStore(filepath.Join(t.TempDir(), "karon.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()
	if err := SeedDemoData(ctx, store); err != nil {
		t.Fatalf("SeedDemoData: %v", err)
	}

	// 1. Microsoft Teams Adaptive Card 1.4 delivery + per-team webhook routing
	var teamsURL string
	var teamsBody map[string]any
	teamsClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			teamsURL = r.URL.String()
			_ = json.NewDecoder(r.Body).Decode(&teamsBody)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("1")), Header: make(http.Header)}, nil
		}),
	}
	teamsRes, err := store.SendTeamsDigestWithClient(ctx, TeamsConfig{
		WebhookURL:     "https://teams.example.org/default",
		TeamWebhooks:   map[string]string{"payments": "https://teams.example.org/payments"},
		ConsoleBaseURL: "https://karon.internal",
	}, "payments", teamsClient)
	if err != nil || !teamsRes.Sent || teamsURL != "https://teams.example.org/payments" {
		t.Fatalf("Teams send failed: sent=%v url=%q err=%v", teamsRes.Sent, teamsURL, err)
	}
	if atts, ok := teamsBody["attachments"].([]any); !ok || len(atts) != 1 {
		t.Fatalf("expected Adaptive Card attachment envelope, got %+v", teamsBody)
	}

	// 2. Jira Remediation Epics embedding Renovate + Claude/Copilot Fix Prompts (create + idempotent update)
	var jiraCreated, jiraUpdated int
	var firstDesc string
	jiraClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/search") {
				// Simulate 1st call finds nothing (create), 2nd call finds SEC-42 (update)
				if jiraCreated == 0 {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"issues":[]}`)), Header: make(http.Header)}, nil
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"issues":[{"key":"SEC-42"}]}`)), Header: make(http.Header)}, nil
			}
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issue") {
				var payload map[string]any
				_ = json.NewDecoder(r.Body).Decode(&payload)
				if fields, ok := payload["fields"].(map[string]any); ok {
					firstDesc, _ = fields["description"].(string)
				}
				jiraCreated++
				return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader(`{"key":"SEC-42"}`)), Header: make(http.Header)}, nil
			}
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/issue/SEC-42") {
				jiraUpdated++
				return &http.Response{StatusCode: 204, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{}`)), Header: make(http.Header)}, nil
		}),
	}
	jiraCfg := JiraConfig{
		BaseURL:    "https://acme.atlassian.net",
		Email:      "bot@acme.io",
		APIToken:   "tok",
		ProjectKey: "SEC",
		IssueType:  "Epic",
	}
	jiraRes1, err := store.PushJiraIssuesWithClient(ctx, jiraCfg, "order-fulfilment-api::prod", jiraClient)
	if err != nil || jiraRes1.CreatedCount != 1 || jiraCreated != 1 {
		t.Fatalf("Jira create failed: res=%+v err=%v", jiraRes1, err)
	}
	if !strings.Contains(firstDesc, "Renovate") || !strings.Contains(firstDesc, "Claude Code") || !strings.Contains(firstDesc, "Copilot") {
		t.Fatalf("expected embedded Renovate/Claude/Copilot prompts in Jira description, got: %s", firstDesc)
	}
	jiraRes2, err := store.PushJiraIssuesWithClient(ctx, jiraCfg, "order-fulfilment-api::prod", jiraClient)
	if err != nil || jiraRes2.UpdatedCount != 1 || jiraUpdated != 1 {
		t.Fatalf("Jira idempotent update failed: res=%+v err=%v", jiraRes2, err)
	}

	// 3. PagerDuty Events API v2 KEV Escalation with per-team routing key
	var pdEvents []map[string]any
	pdClient := &http.Client{
		Transport: v130RoundTripFunc(func(r *http.Request) (*http.Response, error) {
			var ev map[string]any
			_ = json.NewDecoder(r.Body).Decode(&ev)
			pdEvents = append(pdEvents, ev)
			return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader(`{"status":"success"}`)), Header: make(http.Header)}, nil
		}),
	}
	pdRes, err := store.TriggerPagerDutyWithClient(ctx, PagerDutyConfig{
		RoutingKey:      "pd-default-key",
		TeamRoutingKeys: map[string]string{"fulfilment-eng": "pd-fulfilment-key"},
		EventsURL:       "https://events.pagerduty.com/v2/enqueue",
	}, pdClient)
	if err != nil || pdRes.TriggeredCount == 0 || len(pdEvents) == 0 {
		t.Fatalf("PagerDuty trigger failed: res=%+v err=%v", pdRes, err)
	}
	usedTeamKey := false
	for _, ev := range pdEvents {
		if ev["routing_key"] == "pd-fulfilment-key" {
			usedTeamKey = true
		}
		if dk, _ := ev["dedup_key"].(string); !strings.HasPrefix(dk, "karon-kev::") {
			t.Fatalf("expected deterministic karon-kev:: dedup_key, got %q", dk)
		}
	}
	if !usedTeamKey {
		t.Fatalf("expected per-team PagerDuty routing key for fulfilment-eng, events=%+v", pdEvents)
	}

	// 4. Verify HTTP preview endpoints respond 200 OK
	srv := NewServer(store, NewCVEEnricher(store), "", "")
	for _, ep := range []string{
		"/api/v1/integrations/teams/digest",
		"/api/v1/integrations/jira/preview",
		"/api/v1/integrations/pagerduty/preview",
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ep, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", ep, rec.Code, rec.Body.String())
		}
	}
}
