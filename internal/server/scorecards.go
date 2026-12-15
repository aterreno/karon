package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// TeamScorecard summarizes runtime hygiene, vulnerability exposure, and governance for an engineering team.
type TeamScorecard struct {
	Team               string `json:"team"`
	BusinessUnit       string `json:"business_unit"`
	AppCount           int    `json:"app_count"`
	Score              int    `json:"score"` // 0-100
	Grade              string `json:"grade"` // A, B, C, D, F
	EOLCount           int    `json:"eol_count"`
	KEVCount           int    `json:"kev_count"`
	ExploitableCVEs    int    `json:"exploitable_cves"`
	ExpiringCerts      int    `json:"expiring_certs"`
	ShadowCount        int    `json:"shadow_count"`
	HighRiskLicenses   int    `json:"high_risk_licenses"`
	ProvenanceCoverage int    `json:"provenance_coverage_pct"`
}

// DailyMetricPoint captures a daily historical snapshot of org-wide risk for burn-down trend charts.
type DailyMetricPoint struct {
	Date             string `json:"date"` // YYYY-MM-DD
	TotalApps        int    `json:"total_apps"`
	TotalHosts       int    `json:"total_hosts"`
	TotalProcesses   int    `json:"total_processes"`
	EOLProcesses     int    `json:"eol_processes"`
	EOLHosts         int    `json:"eol_hosts"`
	ShadowProcesses  int    `json:"shadow_processes"`
	UniqueCVEs       int    `json:"unique_cves"`
	KEVCount         int    `json:"kev_count"`
	ExploitableCVEs  int    `json:"exploitable_cves"`
	ExpiredCerts     int    `json:"expired_certs"`
	ExpiringCerts    int    `json:"expiring_certs"`
	HighRiskLicenses int    `json:"high_risk_licenses"`
	AvgHygieneScore  int    `json:"avg_hygiene_score"`
}

// DXCatalogEntity models a ready-to-sync DX (getdx.com) service catalog & scorecard payload.
type DXCatalogEntity struct {
	Identifier string         `json:"identifier"`
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	OwnerTeam  string         `json:"owner_team"`
	Domain     string         `json:"domain"`
	Properties map[string]any `json:"properties"`
}

// ScorecardsResponse bundles org grade, team scorecards, 30-day trends, and DX catalog preview.
type ScorecardsResponse struct {
	OrgScore         int                `json:"org_score"`
	OrgGrade         string             `json:"org_grade"`
	GeneratedAt      string             `json:"generated_at"`
	Teams            []TeamScorecard    `json:"teams"`
	Trends           []DailyMetricPoint `json:"trends"`
	DXCatalogPreview []DXCatalogEntity  `json:"dx_catalog_preview"`
}

func gradeForScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 50:
		return "D"
	default:
		return "F"
	}
}

// RecordDailyMetrics snapshots today's org-wide risk counters into daily_metrics (idempotent upsert).
func (s *Store) RecordDailyMetrics(ctx context.Context) error {
	ov, err := s.GetOverview(ctx)
	if err != nil {
		return err
	}
	sc, _ := s.computeTeamScorecards(ctx)
	avgScore := 100
	if len(sc) > 0 {
		sum := 0
		for _, t := range sc {
			sum += t.Score
		}
		avgScore = sum / len(sc)
	}
	today := time.Now().UTC().Format("2006-01-02")
	_, err = s.exec(ctx, `
		INSERT INTO daily_metrics (
			metric_date, total_apps, total_hosts, total_processes, eol_processes, eol_hosts,
			shadow_processes, unique_cves, kev_count, exploitable_cves, expired_certs,
			expiring_certs, high_risk_licenses, avg_hygiene_score
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(metric_date) DO UPDATE SET
			total_apps=excluded.total_apps,
			total_hosts=excluded.total_hosts,
			total_processes=excluded.total_processes,
			eol_processes=excluded.eol_processes,
			eol_hosts=excluded.eol_hosts,
			shadow_processes=excluded.shadow_processes,
			unique_cves=excluded.unique_cves,
			kev_count=excluded.kev_count,
			exploitable_cves=excluded.exploitable_cves,
			expired_certs=excluded.expired_certs,
			expiring_certs=excluded.expiring_certs,
			high_risk_licenses=excluded.high_risk_licenses,
			avg_hygiene_score=excluded.avg_hygiene_score
	`, today, ov.TotalApps, ov.TotalHosts, ov.TotalProcesses, ov.EOLProcesses, ov.EOLHosts,
		ov.ShadowProcesses, ov.UniqueCVEs, ov.KEVCount, ov.ExploitableCVEs,
		ov.ExpiredCerts, ov.ExpiringCerts, ov.HighRiskLicenses, avgScore)
	return err
}

// GetScorecards computes live per-team hygiene scorecards, 30-day risk trends, and DX catalog preview.
func (s *Store) GetScorecards(ctx context.Context) (*ScorecardsResponse, error) {
	teams, err := s.computeTeamScorecards(ctx)
	if err != nil {
		return nil, err
	}
	orgScore := 100
	if len(teams) > 0 {
		total := 0
		for _, t := range teams {
			total += t.Score
		}
		orgScore = total / len(teams)
	}

	// Load historical trends (latest 30 days ascending)
	trends := []DailyMetricPoint{}
	if rows, err := s.query(ctx, `
		SELECT metric_date, total_apps, total_hosts, total_processes, eol_processes, eol_hosts,
		       shadow_processes, unique_cves, kev_count, exploitable_cves, expired_certs,
		       expiring_certs, high_risk_licenses, avg_hygiene_score
		FROM daily_metrics
		ORDER BY metric_date DESC
		LIMIT 30
	`); err == nil {
		for rows.Next() {
			var p DailyMetricPoint
			if rows.Scan(
				&p.Date, &p.TotalApps, &p.TotalHosts, &p.TotalProcesses, &p.EOLProcesses, &p.EOLHosts,
				&p.ShadowProcesses, &p.UniqueCVEs, &p.KEVCount, &p.ExploitableCVEs, &p.ExpiredCerts,
				&p.ExpiringCerts, &p.HighRiskLicenses, &p.AvgHygieneScore,
			) == nil {
				trends = append(trends, p)
			}
		}
		rows.Close()
	}
	// Reverse to chronological ascending order
	for i, j := 0, len(trends)-1; i < j; i, j = i+1, j-1 {
		trends[i], trends[j] = trends[j], trends[i]
	}

	// Build DX (getdx.com) catalog preview per app (ready for future DX API connector)
	apps, _ := s.ListApps(ctx, "", "", "")
	procs, _ := s.queryProcesses(ctx, "")
	repoByApp := map[string]string{}
	for _, p := range procs {
		if p.GitRepo != "" && repoByApp[p.AppID] == "" {
			repoByApp[p.AppID] = p.GitRepo
		}
	}
	highLicByApp := s.countHighRiskLicensesByApp(ctx)

	dxPreview := make([]DXCatalogEntity, 0, len(apps))
	for _, a := range apps {
		appScore := 100
		if a.HasEOL {
			appScore -= 25
		}
		if a.HasShadow {
			appScore -= 15
		}
		appScore -= a.VulnCounts["CRITICAL"] * 15
		appScore -= a.VulnCounts["HIGH"] * 5
		if highLicByApp[a.ID] > 0 {
			appScore -= 15
		}
		if appScore < 10 {
			appScore = 10
		}
		dxPreview = append(dxPreview, DXCatalogEntity{
			Identifier: a.Name,
			Name:       a.Name,
			Type:       "service",
			OwnerTeam:  a.Team,
			Domain:     a.BusinessUnit,
			Properties: map[string]any{
				"karon_environment":       a.Environment,
				"karon_criticality":       a.Criticality,
				"karon_hygiene_score":     appScore,
				"karon_hygiene_grade":     gradeForScore(appScore),
				"karon_has_eol_runtime":   a.HasEOL,
				"karon_has_shadow_procs":  a.HasShadow,
				"karon_critical_cves":     a.VulnCounts["CRITICAL"],
				"karon_high_cves":         a.VulnCounts["HIGH"],
				"karon_high_risk_license": highLicByApp[a.ID],
				"karon_runtimes":          a.Runtimes,
				"karon_platforms":         a.Platforms,
				"karon_git_repo":          repoByApp[a.ID],
			},
		})
	}

	return &ScorecardsResponse{
		OrgScore:         orgScore,
		OrgGrade:         gradeForScore(orgScore),
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
		Teams:            teams,
		Trends:           trends,
		DXCatalogPreview: dxPreview,
	}, nil
}

func (s *Store) computeTeamScorecards(ctx context.Context) ([]TeamScorecard, error) {
	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	procs, _ := s.queryProcesses(ctx, "")
	certs, _ := s.ListTLSCerts(ctx, "")
	vulns, _ := s.ListVulnerabilities(ctx, "", "", "")
	highLicByApp := s.countHighRiskLicensesByApp(ctx)

	type teamAcc struct {
		sc             TeamScorecard
		appIDs         map[string]bool
		totalProcs     int
		provProcs      int
		seenKEV        map[string]bool
		seenExploitCVE map[string]bool
	}
	byTeam := map[string]*teamAcc{}
	appToTeam := map[string]string{}

	for _, a := range apps {
		team := strings.TrimSpace(a.Team)
		if team == "" {
			team = "unassigned"
		}
		appToTeam[a.ID] = team
		acc, ok := byTeam[team]
		if !ok {
			acc = &teamAcc{
				sc: TeamScorecard{
					Team:         team,
					BusinessUnit: a.BusinessUnit,
				},
				appIDs:         map[string]bool{},
				seenKEV:        map[string]bool{},
				seenExploitCVE: map[string]bool{},
			}
			byTeam[team] = acc
		}
		acc.appIDs[a.ID] = true
		acc.sc.HighRiskLicenses += highLicByApp[a.ID]
	}

	for _, p := range procs {
		team := appToTeam[p.AppID]
		acc, ok := byTeam[team]
		if !ok {
			continue
		}
		acc.totalProcs++
		if p.GitRepo != "" || p.GitCommit != "" {
			acc.provProcs++
		}
		if p.EOLStatus == "eol" || p.OSEOLStatus == "eol" {
			acc.sc.EOLCount++
		}
		if p.IsUnmapped {
			acc.sc.ShadowCount++
		}
	}

	for _, c := range certs {
		if c.Status == "expired" || c.Status == "expiring_soon" {
			if acc, ok := byTeam[appToTeam[c.AppID]]; ok {
				acc.sc.ExpiringCerts++
			}
		}
	}

	for _, v := range vulns {
		isExploit := v.IsKEV || v.EPSSScore >= 0.1
		for _, br := range v.BlastRadius {
			acc, ok := byTeam[appToTeam[br.AppID]]
			if !ok {
				continue
			}
			if v.IsKEV && !acc.seenKEV[v.ID] {
				acc.seenKEV[v.ID] = true
				acc.sc.KEVCount++
			}
			if isExploit && !acc.seenExploitCVE[v.ID] {
				acc.seenExploitCVE[v.ID] = true
				acc.sc.ExploitableCVEs++
			}
		}
	}

	out := make([]TeamScorecard, 0, len(byTeam))
	for _, acc := range byTeam {
		acc.sc.AppCount = len(acc.appIDs)
		if acc.totalProcs > 0 {
			acc.sc.ProvenanceCoverage = (acc.provProcs * 100) / acc.totalProcs
		}
		// Compute 0-100 runtime hygiene score normalized across team size
		score := 100
		score -= acc.sc.KEVCount * 18
		score -= acc.sc.ExploitableCVEs * 6
		score -= acc.sc.EOLCount * 10
		score -= acc.sc.ExpiringCerts * 10
		score -= acc.sc.ShadowCount * 12
		score -= acc.sc.HighRiskLicenses * 10
		if score < 5 {
			score = 5
		}
		if score > 100 {
			score = 100
		}
		acc.sc.Score = score
		acc.sc.Grade = gradeForScore(score)
		out = append(out, acc.sc)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score < out[j].Score // Lowest-scoring teams first for immediate leadership focus
		}
		return out[i].Team < out[j].Team
	})
	return out, nil
}

func (s *Store) countHighRiskLicensesByApp(ctx context.Context) map[string]int {
	out := map[string]int{}
	if rows, err := s.query(ctx, `
		SELECT app_id, COUNT(DISTINCT name || '|' || license_id)
		FROM components
		WHERE license_risk = 'high'
		GROUP BY app_id
	`); err == nil {
		for rows.Next() {
			var aid string
			var cnt int
			if rows.Scan(&aid, &cnt) == nil {
				out[aid] = cnt
			}
		}
		rows.Close()
	}
	return out
}

// RenderBackstageCatalogYAML produces a standard Backstage catalog-info.yaml enriched with live Karon telemetry.
func (s *Store) RenderBackstageCatalogYAML(ctx context.Context, appID string) (string, error) {
	detail, err := s.GetAppDetail(ctx, appID)
	if err != nil {
		return "", err
	}
	a := detail.App
	gitRepo := ""
	gitCommit := ""
	for _, p := range detail.Processes {
		if gitRepo == "" && p.GitRepo != "" {
			gitRepo = p.GitRepo
		}
		if gitCommit == "" && p.GitCommit != "" {
			gitCommit = p.GitCommit
		}
	}

	var b strings.Builder
	b.WriteString("apiVersion: backstage.io/v1alpha1\n")
	b.WriteString("kind: Component\n")
	b.WriteString("metadata:\n")
	fmt.Fprintf(&b, "  name: %s\n", yamlSafe(a.Name))
	fmt.Fprintf(&b, "  description: \"Discovered live by Karon (%s) across %d host(s) and %d process(es)\"\n",
		escapeYAMLDoubleQuoted(a.Environment), len(detail.Hosts), len(detail.Processes))
	b.WriteString("  annotations:\n")
	fmt.Fprintf(&b, "    karon.io/app-id: %q\n", a.ID)
	fmt.Fprintf(&b, "    karon.io/environment: %q\n", a.Environment)
	fmt.Fprintf(&b, "    karon.io/criticality: %q\n", a.Criticality)
	fmt.Fprintf(&b, "    karon.io/has-eol: %q\n", fmt.Sprintf("%v", a.HasEOL))
	if gitRepo != "" {
		fmt.Fprintf(&b, "    backstage.io/source-location: %q\n", "url:"+gitRepo)
	}
	if gitCommit != "" {
		fmt.Fprintf(&b, "    karon.io/git-commit: %q\n", gitCommit)
	}
	if len(a.Runtimes) > 0 {
		b.WriteString("  tags:\n")
		seen := map[string]bool{}
		for _, rt := range a.Runtimes {
			tag := strings.ToLower(strings.Fields(rt)[0])
			if tag != "" && !seen[tag] {
				seen[tag] = true
				fmt.Fprintf(&b, "    - %s\n", yamlSafe(tag))
			}
		}
	}
	b.WriteString("spec:\n")
	b.WriteString("  type: service\n")
	lifecycle := "production"
	if strings.EqualFold(a.Environment, "dev") || strings.EqualFold(a.Environment, "staging") {
		lifecycle = "experimental"
	} else if a.HasEOL {
		lifecycle = "deprecated"
	}
	fmt.Fprintf(&b, "  lifecycle: %s\n", lifecycle)
	owner := a.Team
	if owner == "" {
		owner = "unknown"
	}
	fmt.Fprintf(&b, "  owner: group:%s\n", yamlSafe(owner))
	if a.BusinessUnit != "" {
		fmt.Fprintf(&b, "  system: %s\n", yamlSafe(strings.ToLower(strings.ReplaceAll(a.BusinessUnit, " ", "-"))))
	}
	return b.String(), nil
}

func yamlSafe(s string) string {
	var out strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			out.WriteRune(r)
		} else if r == ' ' || r == '/' {
			out.WriteRune('-')
		}
	}
	res := strings.Trim(out.String(), "-")
	if res == "" {
		return "unknown"
	}
	return res
}
