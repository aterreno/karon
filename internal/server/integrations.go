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

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (only http/https allowed)", u.Scheme)
	}
	return nil
}

// SlackDigestResponse bundles a ready-to-post Slack Block Kit weekly executive digest + plain-text summary.
type SlackDigestResponse struct {
	GeneratedAt       string         `json:"generated_at"`
	WebhookConfigured bool           `json:"webhook_configured"`
	Sent              bool           `json:"sent"`
	DeliveryNote      string         `json:"delivery_note,omitempty"`
	SummaryText       string         `json:"summary_text"`
	SlackPayload      map[string]any `json:"slack_payload"`
}

// ServiceNowConfig holds optional live ServiceNow REST credentials (zero creds required for preview/export).
type ServiceNowConfig struct {
	InstanceURL string // e.g. https://acme.service-now.com
	Username    string
	Password    string
}

func (c ServiceNowConfig) Enabled() bool {
	return strings.TrimSpace(c.InstanceURL) != "" && strings.TrimSpace(c.Username) != "" && strings.TrimSpace(c.Password) != ""
}

// ServiceNowPreviewResponse models ready-to-sync ServiceNow CMDB CIs and Security Incidents.
type ServiceNowPreviewResponse struct {
	GeneratedAt   string           `json:"generated_at"`
	LiveConnected bool             `json:"live_connected"`
	InstanceURL   string           `json:"instance_url,omitempty"`
	CMDBRecords   []map[string]any `json:"cmdb_records"`
	Incidents     []map[string]any `json:"incidents"`
	SyncedCount   int              `json:"synced_count,omitempty"`
	SyncNote      string           `json:"sync_note,omitempty"`
}

// BuildSlackDigest composes a rich Slack Block Kit executive digest from live Karon telemetry.
func (s *Store) BuildSlackDigest(ctx context.Context, webhookConfigured bool) (*SlackDigestResponse, error) {
	ov, err := s.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	sc, _ := s.GetScorecards(ctx)
	topo, _ := s.GetServiceTopology(ctx)
	posture, _ := s.GetPostureSummary(ctx, "", "")

	orgScore, orgGrade := 100, "A"
	scoreDeltaStr := "0"
	if sc != nil {
		orgScore, orgGrade = sc.OrgScore, sc.OrgGrade
		if len(sc.Trends) >= 2 {
			delta := sc.Trends[len(sc.Trends)-1].AvgHygieneScore - sc.Trends[0].AvgHygieneScore
			if delta >= 0 {
				scoreDeltaStr = fmt.Sprintf("+%d", delta)
			} else {
				scoreDeltaStr = fmt.Sprintf("%d", delta)
			}
		}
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
		"Karon Weekly Runtime & Cyber Digest — Hygiene %d/100 (Grade %s, %s trend) | %d Apps | %d CISA KEVs | %d EOL Runtimes | %d TLS Alerts | %d High-Risk Licenses | %d Critical Posture | %d Live Attack Paths",
		orgScore, orgGrade, scoreDeltaStr, ov.TotalApps, ov.KEVCount, ov.EOLProcesses,
		ov.ExpiredCerts+ov.ExpiringCerts, ov.HighRiskLicenses, critPosture, attackPaths,
	)

	topTeamLines := []string{}
	if sc != nil {
		for i, t := range sc.Teams {
			if i >= 4 {
				break
			}
			topTeamLines = append(topTeamLines, fmt.Sprintf("• *%s* — Grade `%s` (%d/100) · %d KEV · %d EOL · %d High-Risk Lic",
				t.Team, t.Grade, t.Score, t.KEVCount, t.EOLCount, t.HighRiskLicenses))
		}
	}

	blocks := []map[string]any{
		{
			"type": "header",
			"text": map[string]string{
				"type": "plain_text",
				"text": fmt.Sprintf("Karon Weekly Runtime & Cyber Digest (Grade %s · %d/100)", orgGrade, orgScore),
			},
		},
		{
			"type": "section",
			"fields": []map[string]string{
				{"type": "mrkdwn", "text": fmt.Sprintf("*Org Hygiene Trend*\n`%d/100` (%s)", orgScore, scoreDeltaStr)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Estate Discovered*\n`%d` apps · `%d` hosts · `%d` procs", ov.TotalApps, ov.TotalHosts, ov.TotalProcesses)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Exploited CISA KEVs*\n`%d` active KEVs (`%d` total CVEs)", ov.KEVCount, ov.UniqueCVEs)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Legacy & TLS Alerts*\n`%d` EOL runtimes · `%d` TLS certs", ov.EOLProcesses, ov.ExpiredCerts+ov.ExpiringCerts)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Runtime Hardening*\n`%d` critical posture · `%d` attack paths", critPosture, attackPaths)},
				{"type": "mrkdwn", "text": fmt.Sprintf("*Supply-Chain Licenses*\n`%d` high-risk (AGPL/GPL/BSL)", ov.HighRiskLicenses)},
			},
		},
	}
	if len(topTeamLines) > 0 {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]string{
				"type": "mrkdwn",
				"text": "*Teams Needing Immediate Focus:*\n" + strings.Join(topTeamLines, "\n"),
			},
		})
	}

	payload := map[string]any{
		"text":   summary,
		"blocks": blocks,
	}

	return &SlackDigestResponse{
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		WebhookConfigured: webhookConfigured,
		SummaryText:       summary,
		SlackPayload:      payload,
	}, nil
}

// SendSlackDigest builds and posts the Block Kit digest to webhookURL (or returns dry-run preview if unset).
func (s *Store) SendSlackDigest(ctx context.Context, webhookURL string) (*SlackDigestResponse, error) {
	return s.SendSlackDigestWithClient(ctx, webhookURL, nil)
}

// SendSlackDigestWithClient posts the Block Kit digest using a caller-provided HTTP client (enabling offline unit tests).
func (s *Store) SendSlackDigestWithClient(ctx context.Context, webhookURL string, client *http.Client) (*SlackDigestResponse, error) {
	urlStr := strings.TrimSpace(webhookURL)
	digest, err := s.BuildSlackDigest(ctx, urlStr != "")
	if err != nil {
		return nil, err
	}
	if urlStr == "" {
		digest.DeliveryNote = "Dry-run preview: set KARON_WEBHOOK_URL on karon-server to deliver live Slack digests."
		return digest, nil
	}
	if err := validateHTTPURL(urlStr); err != nil {
		digest.DeliveryNote = "Invalid webhook URL: " + err.Error()
		return digest, err
	}
	raw, _ := json.Marshal(digest.SlackPayload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bytes.NewReader(raw))
	if err != nil {
		return digest, err
	}
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		digest.DeliveryNote = "Webhook delivery failed: " + err.Error()
		return digest, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		digest.DeliveryNote = fmt.Sprintf("Slack webhook returned HTTP %d", resp.StatusCode)
		return digest, fmt.Errorf("slack webhook returned HTTP %d", resp.StatusCode)
	}
	digest.Sent = true
	digest.DeliveryNote = fmt.Sprintf("Delivered to Slack webhook (HTTP %d)", resp.StatusCode)
	return digest, nil
}

// BuildServiceNowPreview produces ready-to-ingest ServiceNow CMDB (`cmdb_ci_appl`) and Security Incident (`incident`) payloads.
func (s *Store) BuildServiceNowPreview(ctx context.Context, cfg ServiceNowConfig) (*ServiceNowPreviewResponse, error) {
	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	vulns, _ := s.ListVulnerabilities(ctx, "KEV", "", "")
	certs, _ := s.ListTLSCerts(ctx, "")
	posture, _ := s.GetPostureSummary(ctx, "CRITICAL", "")
	procs, _ := s.queryProcesses(ctx, "")

	repoByApp := map[string]string{}
	for _, p := range procs {
		if p.GitRepo != "" && repoByApp[p.AppID] == "" {
			repoByApp[p.AppID] = p.GitRepo
		}
	}

	cmdb := make([]map[string]any, 0, len(apps))
	for _, a := range apps {
		status := "Installed"
		if a.HasEOL {
			status = "End of Life / Modernization Required"
		}
		cmdb = append(cmdb, map[string]any{
			"table":                "cmdb_ci_appl",
			"correlation_id":       "karon:" + a.ID,
			"name":                 a.Name,
			"environment":          a.Environment,
			"support_group":        firstNonEmpty(a.Team, "unassigned"),
			"owned_by":             a.Owner,
			"business_unit":        a.BusinessUnit,
			"busines_criticality":  a.Criticality,
			"install_status":       status,
			"version":              strings.Join(a.Runtimes, ", "),
			"short_description":    fmt.Sprintf("Live Karon discovery: %d host(s), %d process(es), platforms=%s", a.HostCount, a.ProcessCount, strings.Join(a.Platforms, ",")),
			"u_git_repository":     repoByApp[a.ID],
			"u_has_eol_runtime":    a.HasEOL,
			"u_critical_cve_count": a.VulnCounts["CRITICAL"],
		})
	}

	incidents := []map[string]any{}
	seenInc := map[string]bool{}
	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		for _, br := range v.BlastRadius {
			key := "kev:" + v.ID + ":" + br.AppID
			if seenInc[key] {
				continue
			}
			seenInc[key] = true
			incidents = append(incidents, map[string]any{
				"table":             "incident",
				"correlation_id":    key,
				"category":          "Security",
				"urgency":           "1",
				"impact":            "1",
				"assignment_group":  firstNonEmpty(br.Team, "security-operations"),
				"cmdb_ci":           br.AppName,
				"short_description": fmt.Sprintf("[Karon P0 KEV] %s on %s (%s)", v.ID, br.AppName, br.PackageName),
				"description":       fmt.Sprintf("Actively exploited CISA KEV %s detected live on %s (%s) in %s. Upgrade %s from %s to %s.", v.ID, br.Hostname, br.Exposure, br.SourceDir, br.PackageName, br.InstalledVersion, firstNonEmpty(br.FixedVersion, "latest")),
			})
		}
	}
	for _, c := range certs {
		if c.IsExpired {
			key := fmt.Sprintf("tls:%s:%s:%d", c.AppID, c.SubjectCN, c.Port)
			if seenInc[key] {
				continue
			}
			seenInc[key] = true
			incidents = append(incidents, map[string]any{
				"table":             "incident",
				"correlation_id":    key,
				"category":          "Infrastructure",
				"urgency":           "1",
				"impact":            "2",
				"cmdb_ci":           c.AppName,
				"short_description": fmt.Sprintf("[Karon Expired TLS] %s on %s:%d", c.SubjectCN, c.Hostname, c.Port),
				"description":       fmt.Sprintf("TLS certificate %s expired %d day(s) ago on %s:%d (issuer: %s).", c.SubjectCN, -c.DaysUntilExpiry, c.Hostname, c.Port, c.Issuer),
			})
		}
	}
	if posture != nil {
		for _, f := range posture.Findings {
			key := fmt.Sprintf("posture:%s:%s", f.AppID, f.CheckID)
			if seenInc[key] {
				continue
			}
			seenInc[key] = true
			incidents = append(incidents, map[string]any{
				"table":             "incident",
				"correlation_id":    key,
				"category":          "Security",
				"urgency":           "1",
				"impact":            "2",
				"assignment_group":  firstNonEmpty(f.Team, "security-operations"),
				"cmdb_ci":           f.AppName,
				"short_description": fmt.Sprintf("[Karon Posture %s] %s on %s", f.Severity, f.CheckID, f.AppName),
				"description":       fmt.Sprintf("%s — %s Remediation: %s", f.Title, f.Detail, f.Remediation),
			})
		}
	}

	return &ServiceNowPreviewResponse{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		LiveConnected: cfg.Enabled(),
		InstanceURL:   cfg.InstanceURL,
		CMDBRecords:   cmdb,
		Incidents:     incidents,
	}, nil
}

// PushServiceNow sends generated ServiceNow incident/CMDB records via Table API when credentials are configured.
func (s *Store) PushServiceNow(ctx context.Context, cfg ServiceNowConfig) (*ServiceNowPreviewResponse, error) {
	preview, err := s.BuildServiceNowPreview(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		preview.SyncNote = "Offline preview mode: set KARON_SERVICENOW_INSTANCE, KARON_SERVICENOW_USER, and KARON_SERVICENOW_PASSWORD to push directly to ServiceNow Table API."
		return preview, nil
	}
	if err := validateHTTPURL(cfg.InstanceURL); err != nil {
		preview.SyncNote = "Invalid ServiceNow instance URL: " + err.Error()
		return preview, err
	}
	base := strings.TrimRight(cfg.InstanceURL, "/")
	client := &http.Client{Timeout: 15 * time.Second}
	postRecord := func(table string, payload map[string]any) (bool, error) {
		raw, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/now/table/"+table, bytes.NewReader(raw))
		if err != nil {
			return false, nil
		}
		req.SetBasicAuth(cfg.Username, cfg.Password)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return false, err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return resp.StatusCode < 300, nil
	}

	syncedCMDB := 0
	for _, ci := range preview.CMDBRecords {
		ok, err := postRecord("cmdb_ci_appl", ci)
		if err != nil {
			preview.SyncNote = "ServiceNow CMDB push error: " + err.Error()
			return preview, err
		}
		if ok {
			syncedCMDB++
		}
	}

	syncedInc := 0
	for _, inc := range preview.Incidents {
		ok, err := postRecord("incident", inc)
		if err != nil {
			preview.SyncNote = "ServiceNow incident push error: " + err.Error()
			return preview, err
		}
		if ok {
			syncedInc++
		}
	}
	preview.SyncedCount = syncedCMDB + syncedInc
	preview.SyncNote = fmt.Sprintf("Pushed %d CMDB CI(s) and %d incident(s) to %s", syncedCMDB, syncedInc, base)
	return preview, nil
}
