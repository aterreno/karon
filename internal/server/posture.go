package server

import (
	"context"
	"strings"
)

// SecurityFindingView represents a live runtime security hardening finding joined with app & host context.
type SecurityFindingView struct {
	ID          int64  `json:"id"`
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	Team        string `json:"team"`
	HostID      string `json:"host_id"`
	Hostname    string `json:"hostname"`
	Platform    string `json:"platform"`
	CheckID     string `json:"check_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	ServedDir   string `json:"served_dir"`
	LastSeenAt  string `json:"last_seen_at"`
}

// PostureSummaryResponse aggregates org-wide passive runtime security hardening findings.
type PostureSummaryResponse struct {
	TotalFindings  int                   `json:"total_findings"`
	SeverityCounts map[string]int        `json:"severity_counts"`
	CheckCounts    map[string]int        `json:"check_counts"`
	Findings       []SecurityFindingView `json:"findings"`
}

// GetPostureSummary queries live runtime hardening & misconfiguration findings.
func (s *Store) GetPostureSummary(ctx context.Context, severityFilter, appFilter string) (*PostureSummaryResponse, error) {
	resp := &PostureSummaryResponse{
		SeverityCounts: map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
		CheckCounts:    map[string]int{},
		Findings:       []SecurityFindingView{},
	}

	where := `WHERE 1=1`
	var args []any
	if aid := strings.TrimSpace(appFilter); aid != "" {
		where += ` AND f.app_id = ?`
		args = append(args, aid)
	}
	wantSev := strings.ToUpper(strings.TrimSpace(severityFilter))
	if wantSev == "ALL" {
		wantSev = ""
	}

	rows, err := s.query(ctx, `
		SELECT f.id, f.app_id, a.name, a.environment, a.team, f.host_id, h.hostname, h.platform,
		       f.check_id, f.severity, f.title, f.detail, f.remediation, f.pid, f.process_name, f.served_dir, f.last_seen_at
		FROM security_findings f
		JOIN apps a ON f.app_id = a.id
		JOIN hosts h ON f.host_id = h.id
		`+where+`
		ORDER BY CASE UPPER(f.severity) WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 ELSE 4 END,
		         a.name ASC, f.check_id ASC
		LIMIT 2000
	`, args...)
	if err != nil {
		return resp, err
	}
	defer rows.Close()

	totalAll := 0
	for rows.Next() {
		var f SecurityFindingView
		if err := rows.Scan(
			&f.ID, &f.AppID, &f.AppName, &f.Environment, &f.Team, &f.HostID, &f.Hostname, &f.Platform,
			&f.CheckID, &f.Severity, &f.Title, &f.Detail, &f.Remediation, &f.PID, &f.ProcessName, &f.ServedDir, &f.LastSeenAt,
		); err != nil {
			return resp, err
		}
		sev := strings.ToUpper(f.Severity)
		// Always tally KPI counts across all severities so clicking a KPI filter never zeroes sibling cards.
		resp.SeverityCounts[sev]++
		resp.CheckCounts[f.CheckID]++
		totalAll++
		if wantSev == "" || sev == wantSev {
			resp.Findings = append(resp.Findings, f)
		}
	}
	resp.TotalFindings = totalAll
	return resp, nil
}
