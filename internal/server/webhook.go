package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AlertNotifier sends deduplicated webhook alerts (Slack / Teams / PagerDuty / Generic JSON)
// when new CRITICAL or CISA KEV vulnerabilities appear across the landscape.
type AlertNotifier struct {
	webhookURL string
	httpClient *http.Client
	mu         sync.Mutex
	alerted    map[string]bool
}

type WebhookFinding struct {
	CVEID        string   `json:"cve_id"`
	Severity     string   `json:"severity"`
	CVSSScore    float64  `json:"cvss_score"`
	IsKEV        bool     `json:"is_kev"`
	Summary      string   `json:"summary"`
	AffectedApps []string `json:"affected_apps"`
	Teams        []string `json:"teams"`
	FixedVersion string   `json:"fixed_version,omitempty"`
}

type WebhookPayload struct {
	Text      string           `json:"text"` // Slack / MS Teams compatible summary text
	Event     string           `json:"event"`
	Timestamp string           `json:"timestamp"`
	KEVCount  int              `json:"kev_count"`
	Findings  []WebhookFinding `json:"findings"`
}

func NewAlertNotifier(webhookURL string) *AlertNotifier {
	return &AlertNotifier{
		webhookURL: strings.TrimSpace(webhookURL),
		httpClient: newSafeOutboundHTTPClient(10 * time.Second),
		alerted:    make(map[string]bool),
	}
}

// NotifyNewCriticalOrKEV inspects current vulnerabilities and fires a single batched webhook
// for any newly discovered CRITICAL or CISA KEV findings.
func (n *AlertNotifier) NotifyNewCriticalOrKEV(ctx context.Context, vulns []VulnerabilitySummary) (int, error) {
	if n == nil || n.webhookURL == "" {
		return 0, nil
	}
	if err := validateHTTPURL(n.webhookURL); err != nil {
		return 0, fmt.Errorf("invalid webhook URL: %w", err)
	}

	n.mu.Lock()
	var fresh []WebhookFinding
	var freshIDs []string
	kevCount := 0
	for _, v := range vulns {
		if !v.IsKEV && strings.ToUpper(v.Severity) != "CRITICAL" {
			continue
		}
		if n.alerted[v.ID] {
			continue
		}
		freshIDs = append(freshIDs, v.ID)
		if v.IsKEV {
			kevCount++
		}

		appSet := map[string]bool{}
		teamSet := map[string]bool{}
		var apps, teams []string
		fixed := ""
		for _, br := range v.BlastRadius {
			lbl := br.AppName + " (" + br.Environment + ")"
			if !appSet[lbl] {
				appSet[lbl] = true
				apps = append(apps, lbl)
			}
			if br.Team != "" && !teamSet[br.Team] {
				teamSet[br.Team] = true
				teams = append(teams, br.Team)
			}
			if fixed == "" && br.FixedVersion != "" {
				fixed = br.FixedVersion
			}
		}
		fresh = append(fresh, WebhookFinding{
			CVEID:        v.ID,
			Severity:     v.Severity,
			CVSSScore:    v.CVSSScore,
			IsKEV:        v.IsKEV,
			Summary:      v.Summary,
			AffectedApps: apps,
			Teams:        teams,
			FixedVersion: fixed,
		})
	}
	n.mu.Unlock()

	if len(fresh) == 0 {
		return 0, nil
	}

	var lines []string
	lines = append(lines, fmt.Sprintf("🚨 *Karon Security Alert*: %d new CRITICAL/KEV vulnerabilities detected (%d actively exploited CISA KEV)", len(fresh), kevCount))
	for i, f := range fresh {
		if i >= 10 {
			lines = append(lines, fmt.Sprintf("...and %d more", len(fresh)-10))
			break
		}
		tag := f.Severity
		if f.IsKEV {
			tag = "KEV/" + tag
		}
		fixNote := ""
		if f.FixedVersion != "" {
			fixNote = " → fix: " + f.FixedVersion
		}
		lines = append(lines, fmt.Sprintf("• *%s* [%s] affecting %s%s", f.CVEID, tag, strings.Join(f.AffectedApps, ", "), fixNote))
	}

	payload := WebhookPayload{
		Text:      strings.Join(lines, "\n"),
		Event:     "karon.vulnerabilities.detected",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		KEVCount:  kevCount,
		Findings:  fresh,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhookURL, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode >= 300 {
		return 0, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	// Mark findings as alerted ONLY after successful HTTP delivery so transient failures retry on the next sweep.
	n.mu.Lock()
	for _, id := range freshIDs {
		n.alerted[id] = true
	}
	n.mu.Unlock()
	return len(fresh), nil
}
