package server

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"
)

// ExecutiveBriefing bundles all CTO/CISO boardroom KPIs into one structured report.
type ExecutiveBriefing struct {
	GeneratedAt     string                  `json:"generated_at"`
	OrgScore        int                     `json:"org_score"`
	OrgGrade        string                  `json:"org_grade"`
	Overview        *OverviewResponse       `json:"overview"`
	Scorecards      *ScorecardsResponse     `json:"scorecards"`
	Topology        *ServiceTopologyResponse `json:"topology"`
	Posture         *PostureSummaryResponse `json:"posture"`
	Licenses        *LicenseSummaryResponse `json:"licenses"`
	DORACompliance  *ComplianceReport       `json:"dora_compliance"`
	PCICompliance   *ComplianceReport       `json:"pci_compliance"`
	PolicySummary   *PolicyEvaluationReport `json:"policy_summary"`
	TopActions      []string                `json:"top_actions"`
}

// BuildExecutiveBriefing gathers a holistic boardroom snapshot across risk, compliance, licenses, attack paths, and teams.
func (s *Store) BuildExecutiveBriefing(ctx context.Context, rules []PolicyRule, policySource string) (*ExecutiveBriefing, error) {
	ov, err := s.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	sc, _ := s.GetScorecards(ctx)
	topo, _ := s.GetServiceTopology(ctx)
	posture, _ := s.GetPostureSummary(ctx, "", "")
	lic, _ := s.GetLicenseSummary(ctx, "high")
	dora, _ := s.EvaluateCompliance(ctx, "dora")
	pci, _ := s.EvaluateCompliance(ctx, "pci-dss")
	pol, _ := s.EvaluatePolicies(ctx, rules, policySource, "", "high")
	return buildExecutiveBriefingFromData(ov, sc, topo, posture, lic, dora, pci, pol), nil
}

func buildExecutiveBriefingFromData(
	ov *OverviewResponse,
	sc *ScorecardsResponse,
	topo *ServiceTopologyResponse,
	posture *PostureSummaryResponse,
	lic *LicenseSummaryResponse,
	dora *ComplianceReport,
	pci *ComplianceReport,
	pol *PolicyEvaluationReport,
) *ExecutiveBriefing {
	orgScore, orgGrade := 100, "A"
	if sc != nil {
		orgScore, orgGrade = sc.OrgScore, sc.OrgGrade
	}

	actions := []string{}
	if ov.KEVCount > 0 {
		actions = append(actions, fmt.Sprintf("P0: Patch %d actively exploited CISA KEV vulnerabilities across live production workloads.", ov.KEVCount))
	}
	if topo != nil && len(topo.AttackPaths) > 0 {
		actions = append(actions, fmt.Sprintf("P0: Break %d live attack path(s) connecting exposed/KEV apps to Tier-1 services or datastores (top: %s).", len(topo.AttackPaths), topo.AttackPaths[0].Summary))
	}
	if posture != nil && posture.SeverityCounts["CRITICAL"] > 0 {
		actions = append(actions, fmt.Sprintf("P0: Remediate %d critical runtime misconfiguration(s) (exposed debuggers, unencrypted datastores, privileged containers).", posture.SeverityCounts["CRITICAL"]))
	}
	if ov.ExpiredCerts+ov.ExpiringCerts > 0 {
		actions = append(actions, fmt.Sprintf("P1: Renew %d expired / expiring TLS certificate(s) before service outage.", ov.ExpiredCerts+ov.ExpiringCerts))
	}
	if ov.HighRiskLicenses > 0 {
		actions = append(actions, fmt.Sprintf("P1: Complete legal review for %d high-risk copyleft/source-available library instance(s) (AGPL/GPL/BSL).", ov.HighRiskLicenses))
	}
	if ov.EOLProcesses > 0 || ov.EOLHosts > 0 {
		actions = append(actions, fmt.Sprintf("P2: Schedule modernization for %d End-of-Life runtimes and %d EOL operating systems.", ov.EOLProcesses, ov.EOLHosts))
	}

	return &ExecutiveBriefing{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		OrgScore:       orgScore,
		OrgGrade:       orgGrade,
		Overview:       ov,
		Scorecards:     sc,
		Topology:       topo,
		Posture:        posture,
		Licenses:       lic,
		DORACompliance: dora,
		PCICompliance:  pci,
		PolicySummary:  pol,
		TopActions:     actions,
	}
}

// RenderExecutiveBriefingHTML generates a clean, self-contained print-to-PDF CTO/CISO executive briefing.
func RenderExecutiveBriefingHTML(b *ExecutiveBriefing) string {
	var sb strings.Builder
	sb.WriteString(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Karon Executive Runtime & Cyber Briefing</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 32px; background: #f8fafc; line-height: 1.5; }
  .sheet { max-width: 980px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 36px 40px; box-shadow: 0 4px 20px rgba(15,23,42,0.06); }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 24px; letter-spacing: -0.02em; }
  .sub { color: #475569; font-size: 13px; margin-top: 4px; }
  .grade-box { text-align: right; }
  .grade { display: inline-block; font-size: 28px; font-weight: 800; padding: 6px 16px; border-radius: 8px; background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; font-weight: 600; }
  .kpi-val { font-size: 24px; font-weight: 700; margin-top: 4px; color: #0f172a; }
  .kpi-val.danger { color: #be123c; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.04em; color: #334155; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin-top: 26px; }
  ul.actions { padding-left: 20px; }
  ul.actions li { margin: 8px 0; font-size: 13.5px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 10px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f1f5f9; font-weight: 600; color: #334155; text-transform: uppercase; font-size: 11px; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .pill-crit { background: #ffe4e6; color: #9f1239; }
  .pill-ok { background: #d1fae5; color: #065f46; }
  .print-btn { background: #4f46e5; color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; font-weight: 600; cursor: pointer; font-size: 12px; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: 0; box-shadow: none; padding: 0; } .no-print { display: none; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="header">
    <div>
      <h1>Karon Executive Runtime &amp; Cyber Landscape Briefing</h1>
      <div class="sub">Generated ` + html.EscapeString(b.GeneratedAt) + ` · Live Production Ground-Truth Inventory</div>
    </div>
    <div class="grade-box">
      <div class="grade">Grade ` + html.EscapeString(b.OrgGrade) + ` · ` + fmt.Sprintf("%d/100", b.OrgScore) + `</div>
      <div class="no-print" style="margin-top:8px"><button class="print-btn" onclick="window.print()">Print / Save as PDF</button></div>
    </div>
  </div>
`)

	ov := b.Overview
	doraPct := 0
	if b.DORACompliance != nil {
		doraPct = b.DORACompliance.ScorePercent
	}
	pciPct := 0
	if b.PCICompliance != nil {
		pciPct = b.PCICompliance.ScorePercent
	}
	attackCnt := 0
	if b.Topology != nil {
		attackCnt = len(b.Topology.AttackPaths)
	}

	fmt.Fprintf(&sb, `  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Live Applications / Hosts</div><div class="kpi-val">%d / %d</div></div>
    <div class="kpi"><div class="kpi-label">Active CISA KEVs / CVEs</div><div class="kpi-val danger">%d / %d</div></div>
    <div class="kpi"><div class="kpi-label">EOL Runtimes / Posture</div><div class="kpi-val danger">%d / %d</div></div>
    <div class="kpi"><div class="kpi-label">DORA / PCI-DSS 4.0</div><div class="kpi-val">%d%% / %d%%</div></div>
  </div>
`, ov.TotalApps, ov.TotalHosts, ov.KEVCount, ov.UniqueCVEs, ov.EOLProcesses, ov.PostureFindings, doraPct, pciPct)

	sb.WriteString(`  <h2>Prioritized Executive Actions</h2><ul class="actions">`)
	if len(b.TopActions) == 0 {
		sb.WriteString(`<li>All monitored production workloads currently satisfy Karon baseline governance controls.</li>`)
	} else {
		for _, act := range b.TopActions {
			sb.WriteString(`<li>` + html.EscapeString(act) + `</li>`)
		}
	}
	sb.WriteString(`</ul>`)

	if b.Topology != nil && len(b.Topology.AttackPaths) > 0 {
		fmt.Fprintf(&sb, `  <h2>Live Blast-Radius Attack Paths (%d)</h2><table><thead><tr><th>Severity</th><th>Live Path</th><th>Risk Driver</th></tr></thead><tbody>`, attackCnt)
		for i, ap := range b.Topology.AttackPaths {
			if i >= 8 {
				break
			}
			fmt.Fprintf(&sb, `<tr><td><span class="pill pill-crit">%s</span></td><td><strong>%s</strong></td><td>%s</td></tr>`,
				html.EscapeString(ap.Severity), html.EscapeString(ap.Summary), html.EscapeString(ap.Reason))
		}
		sb.WriteString(`</tbody></table>`)
	}

	if b.Scorecards != nil && len(b.Scorecards.Teams) > 0 {
		sb.WriteString(`  <h2>Engineering Team Hygiene League Table</h2><table><thead><tr><th>Team</th><th>Grade</th><th>Apps</th><th>KEV</th><th>EOL</th><th>TLS Alerts</th><th>High-Risk Lic</th><th>Git Provenance</th></tr></thead><tbody>`)
		for _, t := range b.Scorecards.Teams {
			fmt.Fprintf(&sb, `<tr><td><strong>%s</strong></td><td>%s (%d)</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d%%</td></tr>`,
				html.EscapeString(t.Team), html.EscapeString(t.Grade), t.Score, t.AppCount, t.KEVCount, t.EOLCount, t.ExpiringCerts, t.HighRiskLicenses, t.ProvenanceCoverage)
		}
		sb.WriteString(`</tbody></table>`)
	}

	if b.Licenses != nil && len(b.Licenses.Findings) > 0 {
		sb.WriteString(`  <h2>High-Risk Open-Source License Findings (Legal Review)</h2><table><thead><tr><th>License</th><th>Package</th><th>Application</th><th>Team</th></tr></thead><tbody>`)
		for i, f := range b.Licenses.Findings {
			if i >= 10 {
				break
			}
			fmt.Fprintf(&sb, `<tr><td><span class="pill pill-crit">%s</span></td><td>%s@%s</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(f.License), html.EscapeString(f.PackageName), html.EscapeString(f.Version), html.EscapeString(f.AppName), html.EscapeString(f.Team))
		}
		sb.WriteString(`</tbody></table>`)
	}

	sb.WriteString(`</div></body></html>`)
	return sb.String()
}
