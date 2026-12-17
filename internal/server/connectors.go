package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TeamsConfig configures optional Microsoft Teams Incoming Webhook / Power Automate Adaptive Card delivery.
type TeamsConfig struct {
	WebhookURL     string            // Default Teams webhook URL (KARON_TEAMS_WEBHOOK_URL)
	TeamWebhooks   map[string]string // Optional per-team Teams webhook overrides
	ConsoleBaseURL string            // Optional Karon console URL for Adaptive Card deep links
}

func (c TeamsConfig) Enabled() bool {
	return strings.TrimSpace(c.WebhookURL) != "" || len(c.TeamWebhooks) > 0
}

// TeamsCardResponse wraps an Adaptive Card 1.4 executive digest payload and optional live delivery status.
type TeamsCardResponse struct {
	GeneratedAt       string         `json:"generated_at"`
	WebhookConfigured bool           `json:"webhook_configured"`
	Sent              bool           `json:"sent"`
	DeliveryNote      string         `json:"delivery_note,omitempty"`
	SummaryText       string         `json:"summary_text"`
	AdaptiveCard      map[string]any `json:"adaptive_card"`
}

// JiraConfig configures optional Jira Cloud / Server REST credentials for creating/updating remediation epics.
type JiraConfig struct {
	BaseURL    string // e.g. https://acme.atlassian.net (KARON_JIRA_URL)
	Email      string // Atlassian email or username (KARON_JIRA_EMAIL)
	APIToken   string // Atlassian API token / PAT (KARON_JIRA_TOKEN)
	ProjectKey string // Jira project key, e.g. SEC or PLAT (KARON_JIRA_PROJECT)
	IssueType  string // Defaults to "Epic" (or "Task"/"Story")
}

func (c JiraConfig) Enabled() bool {
	return strings.TrimSpace(c.BaseURL) != "" && strings.TrimSpace(c.Email) != "" &&
		strings.TrimSpace(c.APIToken) != "" && strings.TrimSpace(c.ProjectKey) != ""
}

// JiraIssuePreview models one idempotent Jira remediation epic/ticket with embedded Renovate + AI Fix prompts.
type JiraIssuePreview struct {
	AppID           string         `json:"app_id"`
	AppName         string         `json:"app_name"`
	Team            string         `json:"team"`
	DedupLabel      string         `json:"dedup_label"`
	Summary         string         `json:"summary"`
	Priority        string         `json:"priority"`
	ActionCount     int            `json:"action_count"`
	JiraPayload     map[string]any `json:"jira_payload"`
	RemoteIssueKey  string         `json:"remote_issue_key,omitempty"`
}

// JiraPreviewResponse bundles preview or synced Jira remediation epics.
type JiraPreviewResponse struct {
	GeneratedAt   string             `json:"generated_at"`
	LiveConnected bool               `json:"live_connected"`
	ProjectKey    string             `json:"project_key"`
	Issues        []JiraIssuePreview `json:"issues"`
	CreatedCount  int                `json:"created_count"`
	UpdatedCount  int                `json:"updated_count"`
	SyncNote      string             `json:"sync_note,omitempty"`
}

// PagerDutyConfig configures PagerDuty Events API v2 for P1 CISA KEV escalation and auto-resolution.
type PagerDutyConfig struct {
	RoutingKey      string            // Default PagerDuty integration routing key (KARON_PAGERDUTY_ROUTING_KEY)
	TeamRoutingKeys map[string]string // Optional per-team routing keys (team -> routing_key)
	EventsURL       string            // Defaults to https://events.pagerduty.com/v2/enqueue
}

func (c PagerDutyConfig) Enabled() bool {
	return strings.TrimSpace(c.RoutingKey) != "" || len(c.TeamRoutingKeys) > 0
}

func (c PagerDutyConfig) routingKeyForTeam(team string) string {
	if c.TeamRoutingKeys != nil {
		if k := strings.TrimSpace(c.TeamRoutingKeys[strings.ToLower(strings.TrimSpace(team))]); k != "" {
			return k
		}
		if k := strings.TrimSpace(c.TeamRoutingKeys[strings.TrimSpace(team)]); k != "" {
			return k
		}
	}
	return strings.TrimSpace(c.RoutingKey)
}

// PagerDutyPreviewResponse bundles PagerDuty Events API v2 KEV escalation payloads.
type PagerDutyPreviewResponse struct {
	GeneratedAt    string           `json:"generated_at"`
	LiveConnected  bool             `json:"live_connected"`
	TriggeredCount int              `json:"triggered_count"`
	Events         []map[string]any `json:"events"`
	SyncNote       string           `json:"sync_note,omitempty"`
}

// BuildTeamsDigest constructs a Microsoft Teams Adaptive Card 1.4 executive summary from live telemetry.
func (s *Store) BuildTeamsDigest(ctx context.Context, cfg TeamsConfig) (*TeamsCardResponse, error) {
	ov, err := s.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	sc, _ := s.GetScorecards(ctx)
	topo, _ := s.GetServiceTopology(ctx)
	posture, _ := s.GetPostureSummary(ctx, "", "")

	orgScore, orgGrade := 100, "A"
	if sc != nil {
		orgScore, orgGrade = sc.OrgScore, sc.OrgGrade
	}
	attackPaths := 0
	if topo != nil {
		attackPaths = len(topo.AttackPaths)
	}
	critPosture := 0
	if posture != nil {
		critPosture = posture.SeverityCounts["CRITICAL"]
	}

	summary := fmt.Sprintf(
		"Karon Runtime & Security Digest — Hygiene %d/100 (Grade %s) | %d Apps | %d Hosts | %d CISA KEVs | %d EOL Runtimes | %d TLS Alerts | %d Attack Paths",
		orgScore, orgGrade, ov.TotalApps, ov.TotalHosts, ov.KEVCount, ov.EOLProcesses, ov.ExpiredCerts+ov.ExpiringCerts, attackPaths,
	)

	facts := []map[string]string{
		{"title": "Org Hygiene", "value": fmt.Sprintf("%d/100 (Grade %s)", orgScore, orgGrade)},
		{"title": "Live Estate", "value": fmt.Sprintf("%d apps · %d hosts · %d processes", ov.TotalApps, ov.TotalHosts, ov.TotalProcesses)},
		{"title": "Exploited CISA KEVs", "value": fmt.Sprintf("%d active KEVs (%d unique CVEs)", ov.KEVCount, ov.UniqueCVEs)},
		{"title": "EOL & TLS Expiry", "value": fmt.Sprintf("%d EOL runtimes · %d expiring/expired TLS certs", ov.EOLProcesses, ov.ExpiredCerts+ov.ExpiringCerts)},
		{"title": "Hardening & Paths", "value": fmt.Sprintf("%d critical posture · %d live attack paths", critPosture, attackPaths)},
		{"title": "High-Risk Licenses", "value": fmt.Sprintf("%d copyleft / source-available libraries", ov.HighRiskLicenses)},
	}

	body := []map[string]any{
		{
			"type":   "TextBlock",
			"size":   "Large",
			"weight": "Bolder",
			"text":   fmt.Sprintf("Karon Runtime & Cyber Digest — Grade %s (%d/100)", orgGrade, orgScore),
		},
		{
			"type":  "FactSet",
			"facts": facts,
		},
	}

	if sc != nil && len(sc.Teams) > 0 {
		teamFacts := make([]map[string]string, 0, 4)
		for i, t := range sc.Teams {
			if i >= 4 {
				break
			}
			teamFacts = append(teamFacts, map[string]string{
				"title": t.Team,
				"value": fmt.Sprintf("Grade %s (%d/100) · %d KEV · %d EOL · %d High-Risk Lic", t.Grade, t.Score, t.KEVCount, t.EOLCount, t.HighRiskLicenses),
			})
		}
		body = append(body,
			map[string]any{"type": "TextBlock", "weight": "Bolder", "spacing": "Medium", "text": "Priority Teams"},
			map[string]any{"type": "FactSet", "facts": teamFacts},
		)
	}

	cardContent := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
	}
	if base := strings.TrimSpace(cfg.ConsoleBaseURL); base != "" {
		cardContent["actions"] = []map[string]any{
			{"type": "Action.OpenUrl", "title": "Open Karon Console", "url": strings.TrimRight(base, "/") + "/app"},
		}
	}

	envelope := map[string]any{
		"type": "message",
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"contentUrl":  nil,
				"content":     cardContent,
			},
		},
	}

	return &TeamsCardResponse{
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		WebhookConfigured: cfg.Enabled(),
		SummaryText:       summary,
		AdaptiveCard:      envelope,
	}, nil
}

// SendTeamsDigestWithClient posts the Microsoft Teams Adaptive Card 1.4 envelope with SSRF protection.
func (s *Store) SendTeamsDigestWithClient(ctx context.Context, cfg TeamsConfig, team string, client *http.Client) (*TeamsCardResponse, error) {
	res, err := s.BuildTeamsDigest(ctx, cfg)
	if err != nil {
		return nil, err
	}
	targetURL := strings.TrimSpace(cfg.WebhookURL)
	if team != "" && cfg.TeamWebhooks != nil {
		if override := strings.TrimSpace(cfg.TeamWebhooks[strings.ToLower(strings.TrimSpace(team))]); override != "" {
			targetURL = override
		}
	}
	if targetURL == "" {
		res.DeliveryNote = "Dry-run preview: set KARON_TEAMS_WEBHOOK_URL on karon-server to deliver live Microsoft Teams Adaptive Cards."
		return res, nil
	}
	if err := validateHTTPURL(targetURL); err != nil {
		res.DeliveryNote = "Invalid Teams webhook URL: " + err.Error()
		return res, err
	}
	raw, _ := json.Marshal(res.AdaptiveCard)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return res, err
	}
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = newSafeOutboundHTTPClient(10 * time.Second)
	}
	resp, err := client.Do(req)
	if err != nil {
		res.DeliveryNote = "Teams webhook delivery failed: " + err.Error()
		return res, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		res.DeliveryNote = fmt.Sprintf("Teams webhook returned HTTP %d", resp.StatusCode)
		return res, fmt.Errorf("teams webhook returned HTTP %d", resp.StatusCode)
	}
	res.Sent = true
	res.DeliveryNote = fmt.Sprintf("Delivered Adaptive Card 1.4 to Microsoft Teams (HTTP %d)", resp.StatusCode)
	return res, nil
}

// BuildJiraRemediationPreview generates Jira remediation epics/issues embedding live Renovate + Claude/Copilot Fix Prompts.
func (s *Store) BuildJiraRemediationPreview(ctx context.Context, cfg JiraConfig, appIDFilter string) (*JiraPreviewResponse, error) {
	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	projKey := firstNonEmpty(strings.TrimSpace(cfg.ProjectKey), "SEC")
	issueType := firstNonEmpty(strings.TrimSpace(cfg.IssueType), "Epic")

	issues := make([]JiraIssuePreview, 0)
	for _, a := range apps {
		if appIDFilter != "" && a.ID != appIDFilter {
			continue
		}
		if a.VulnCounts["CRITICAL"] == 0 && a.VulnCounts["HIGH"] == 0 && !a.HasEOL {
			continue
		}
		kit, err := s.GenerateAIFixKit(ctx, a.ID)
		if err != nil || kit == nil || kit.ActionCount == 0 {
			continue
		}
		priority := "High"
		if a.VulnCounts["CRITICAL"] > 0 {
			priority = "Highest"
		}
		dedupLabel := "karon-app-" + sanitizeDownloadFilename(a.ID)
		teamLabel := "team-" + sanitizeDownloadFilename(firstNonEmpty(a.Team, "unassigned"))
		summary := fmt.Sprintf("[Karon Remediation] %s (%s): %d live security/EOL action(s)", a.Name, a.Environment, kit.ActionCount)

		desc := fmt.Sprintf(
			"h2. Live Production Remediation Brief (%s / %s)\n"+
				"* *Owning Team:* %s\n"+
				"* *Critical CVEs:* %d | *High CVEs:* %d | *Has EOL:* %v | *Posture Issues:* %d | *High-Risk Licenses:* %d\n\n"+
				"h3. Drop-In Mend Renovate Config ({{renovate.json}})\n"+
				"{code:json}\n%s\n{code}\n\n"+
				"h3. Claude Code Fix Prompt (Zero-Secret, Production-Grounded)\n"+
				"{code}\n%s\n{code}\n\n"+
				"h3. GitHub Copilot Workspace Prompt\n"+
				"{code}\n%s\n{code}\n",
			a.Name, a.Environment, firstNonEmpty(a.Team, "unassigned"),
			a.VulnCounts["CRITICAL"], a.VulnCounts["HIGH"], a.HasEOL, kit.PostureIssueCount, kit.HighRiskLicCount,
			truncateForTicket(kit.RenovateJSON, 4000),
			truncateForTicket(kit.ClaudeCodePrompt, 4000),
			truncateForTicket(kit.CopilotPrompt, 3000),
		)

		payload := map[string]any{
			"fields": map[string]any{
				"project":     map[string]string{"key": projKey},
				"issuetype":   map[string]string{"name": issueType},
				"summary":     summary,
				"description": desc,
				"priority":    map[string]string{"name": priority},
				"labels":      []string{"karon-remediation", dedupLabel, teamLabel},
			},
		}
		issues = append(issues, JiraIssuePreview{
			AppID:       a.ID,
			AppName:     a.Name,
			Team:        a.Team,
			DedupLabel:  dedupLabel,
			Summary:     summary,
			Priority:    priority,
			ActionCount: kit.ActionCount,
			JiraPayload: payload,
		})
	}

	return &JiraPreviewResponse{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		LiveConnected: cfg.Enabled(),
		ProjectKey:    projKey,
		Issues:        issues,
	}, nil
}

// PushJiraIssuesWithClient idempotently creates or updates Jira remediation epics via REST API.
func (s *Store) PushJiraIssuesWithClient(ctx context.Context, cfg JiraConfig, appIDFilter string, client *http.Client) (*JiraPreviewResponse, error) {
	preview, err := s.BuildJiraRemediationPreview(ctx, cfg, appIDFilter)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		preview.SyncNote = "Offline preview mode: set KARON_JIRA_URL, KARON_JIRA_EMAIL, KARON_JIRA_TOKEN, and KARON_JIRA_PROJECT to create Jira remediation epics."
		return preview, nil
	}
	if err := validateHTTPURL(cfg.BaseURL); err != nil {
		preview.SyncNote = "Invalid Jira URL: " + err.Error()
		return preview, err
	}
	base := strings.TrimRight(cfg.BaseURL, "/")
	if client == nil {
		client = newSafeOutboundHTTPClient(15 * time.Second)
	}

	findExistingKey := func(label string) string {
		q := url.Values{}
		q.Set("jql", fmt.Sprintf(`project = "%s" AND labels = "%s" AND statusCategory != Done`, preview.ProjectKey, label))
		q.Set("maxResults", "1")
		q.Set("fields", "key")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/rest/api/2/search?"+q.Encode(), nil)
		if err != nil {
			return ""
		}
		req.SetBasicAuth(cfg.Email, cfg.APIToken)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return ""
		}
		var out struct {
			Issues []struct {
				Key string `json:"key"`
			} `json:"issues"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) == nil && len(out.Issues) > 0 {
			return strings.TrimSpace(out.Issues[0].Key)
		}
		return ""
	}

	for i := range preview.Issues {
		iss := &preview.Issues[i]
		existingKey := findExistingKey(iss.DedupLabel)
		raw, _ := json.Marshal(iss.JiraPayload)

		method := http.MethodPost
		endpoint := base + "/rest/api/2/issue"
		if existingKey != "" {
			method = http.MethodPut
			endpoint = base + "/rest/api/2/issue/" + url.PathEscape(existingKey)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
		if err != nil {
			return preview, err
		}
		req.SetBasicAuth(cfg.Email, cfg.APIToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			preview.SyncNote = "Jira push error: " + err.Error()
			return preview, err
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			err := fmt.Errorf("Jira %s %s returned HTTP %d", method, endpoint, resp.StatusCode)
			preview.SyncNote = err.Error()
			return preview, err
		}
		if existingKey != "" {
			iss.RemoteIssueKey = existingKey
			preview.UpdatedCount++
		} else {
			var created struct {
				Key string `json:"key"`
			}
			_ = json.Unmarshal(bodyBytes, &created)
			iss.RemoteIssueKey = created.Key
			preview.CreatedCount++
		}
	}
	preview.SyncNote = fmt.Sprintf("Synced %d Jira remediation epic(s) to %s (%d created, %d updated)",
		preview.CreatedCount+preview.UpdatedCount, preview.ProjectKey, preview.CreatedCount, preview.UpdatedCount)
	return preview, nil
}

// BuildPagerDutyPreview generates deterministic PagerDuty Events API v2 payloads for all unsuppressed CISA KEVs.
func (s *Store) BuildPagerDutyPreview(ctx context.Context, cfg PagerDutyConfig) (*PagerDutyPreviewResponse, error) {
	vulns, err := s.ListVulnerabilities(ctx, "KEV", "", "")
	if err != nil {
		return nil, err
	}
	events := make([]map[string]any, 0)
	seen := map[string]bool{}
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		for _, br := range v.BlastRadius {
			dedupKey := fmt.Sprintf("karon-kev::%s::%s", br.AppID, v.ID)
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			rk := cfg.routingKeyForTeam(br.Team)
			redactedRK := ""
			if rk != "" {
				redactedRK = "configured"
			}
			events = append(events, map[string]any{
				"routing_key":  redactedRK,
				"event_action": "trigger",
				"dedup_key":    dedupKey,
				"payload": map[string]any{
					"summary":   fmt.Sprintf("[Karon P1 KEV] %s on %s (%s %s)", v.ID, br.AppName, br.PackageName, br.InstalledVersion),
					"source":    firstNonEmpty(br.Hostname, br.AppName),
					"severity":  "critical",
					"component": br.PackageName,
					"group":     firstNonEmpty(br.Team, "security-operations"),
					"class":     "cisa-kev",
					"custom_details": map[string]any{
						"app_id":            br.AppID,
						"cve_id":            v.ID,
						"installed_version": br.InstalledVersion,
						"fixed_version":     firstNonEmpty(br.FixedVersion, "check-advisory"),
						"exposure":          br.Exposure,
						"epss_score":        v.EPSSScore,
						"source_dir":        br.SourceDir,
					},
				},
			})
		}
	}
	return &PagerDutyPreviewResponse{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		LiveConnected: cfg.Enabled(),
		Events:        events,
	}, nil
}

// TriggerPagerDutyWithClient dispatches PagerDuty Events API v2 triggers with per-team routing and SSRF protection.
func (s *Store) TriggerPagerDutyWithClient(ctx context.Context, cfg PagerDutyConfig, client *http.Client) (*PagerDutyPreviewResponse, error) {
	preview, err := s.BuildPagerDutyPreview(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		preview.SyncNote = "Offline preview mode: set KARON_PAGERDUTY_ROUTING_KEY to trigger PagerDuty Events API v2 KEV escalations."
		return preview, nil
	}
	endpoint := firstNonEmpty(strings.TrimSpace(cfg.EventsURL), "https://events.pagerduty.com/v2/enqueue")
	if err := validateHTTPURL(endpoint); err != nil {
		preview.SyncNote = "Invalid PagerDuty Events URL: " + err.Error()
		return preview, err
	}
	if client == nil {
		client = newSafeOutboundHTTPClient(10 * time.Second)
	}

	triggered := 0
	for _, ev := range preview.Events {
		payloadMap, _ := ev["payload"].(map[string]any)
		team, _ := payloadMap["group"].(string)
		rk := cfg.routingKeyForTeam(team)
		if rk == "" {
			continue
		}
		outbound := map[string]any{
			"routing_key":  rk,
			"event_action": ev["event_action"],
			"dedup_key":    ev["dedup_key"],
			"payload":      ev["payload"],
		}
		raw, _ := json.Marshal(outbound)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
		if err != nil {
			return preview, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			preview.TriggeredCount = triggered
			preview.SyncNote = "PagerDuty trigger error: " + err.Error()
			return preview, err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			preview.TriggeredCount = triggered
			err := fmt.Errorf("PagerDuty Events API returned HTTP %d", resp.StatusCode)
			preview.SyncNote = err.Error()
			return preview, err
		}
		triggered++
	}
	preview.TriggeredCount = triggered
	preview.SyncNote = fmt.Sprintf("Dispatched %d PagerDuty Events API v2 KEV escalation(s)", triggered)
	return preview, nil
}

func truncateForTicket(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "\n... (truncated; fetch full payload via Karon API)"
}
