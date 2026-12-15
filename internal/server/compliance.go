package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ComplianceControl captures one auditable technical control evaluated directly from live SQL inventory.
type ComplianceControl struct {
	ID           string   `json:"id"`
	Article      string   `json:"article"`
	Title        string   `json:"title"`
	Status       string   `json:"status"` // PASS, WARN, FAIL
	Metric       string   `json:"metric"`
	Details      string   `json:"details"`
	AffectedApps []string `json:"affected_apps"`
}

// ComplianceReport is a tamper-evident audit evidence pack for DORA, PCI-DSS 4.0, ISO 27001, or NIS2.
type ComplianceReport struct {
	Framework      string              `json:"framework"`
	Title          string              `json:"title"`
	GeneratedAt    string              `json:"generated_at"`
	ScorePercent   int                 `json:"score_percent"`
	PassedControls int                 `json:"passed_controls"`
	WarnControls   int                 `json:"warn_controls"`
	FailedControls int                 `json:"failed_controls"`
	TotalControls  int                 `json:"total_controls"`
	SHA256Digest   string              `json:"sha256_digest"`
	Controls       []ComplianceControl `json:"controls"`
	MarkdownReport string              `json:"markdown_report"`
}

// EvaluateCompliance evaluates concrete technical controls against live Karon inventory for the requested framework.
func (s *Store) EvaluateCompliance(ctx context.Context, framework string) (*ComplianceReport, error) {
	fw := strings.ToLower(strings.TrimSpace(framework))
	if fw == "" {
		fw = "dora"
	}

	ov, err := s.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	hosts, err := s.ListHosts(ctx, "")
	if err != nil {
		return nil, err
	}
	vulns, err := s.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	certs, err := s.ListTLSCerts(ctx, "")
	if err != nil {
		return nil, err
	}

	return evaluateComplianceFromData(fw, ov, apps, hosts, vulns, certs), nil
}

func evaluateComplianceFromData(fw string, ov *OverviewResponse, apps []AppSummary, hosts []HostSummary, vulns []VulnerabilitySummary, certs []TLSCertView) *ComplianceReport {
	now := time.Now().UTC()

	// Pre-compute live audit metrics
	freshHosts := 0
	var staleHostNames []string
	for _, h := range hosts {
		if t, err := time.Parse(time.RFC3339, h.LastSeenAt); err == nil && now.Sub(t) <= 24*time.Hour {
			freshHosts++
		} else {
			staleHostNames = append(staleHostNames, h.Hostname)
		}
	}

	var (
		noSBOMApps   []string
		unownedApps  []string
		shadowApps   []string
		eolApps      []string
		critApps     []string
		kevApps      []string
		expiredCerts []string
		soonCerts    []string
	)
	for _, a := range apps {
		if a.ComponentCount == 0 {
			noSBOMApps = append(noSBOMApps, a.Name)
		}
		owner := strings.ToLower(strings.TrimSpace(a.Owner))
		team := strings.ToLower(strings.TrimSpace(a.Team))
		if owner == "" || owner == "unknown" || owner == "unassigned" || team == "" || team == "unassigned" {
			unownedApps = append(unownedApps, a.Name)
		}
		if a.HasShadow {
			shadowApps = append(shadowApps, a.Name)
		}
		if a.HasEOL {
			eolApps = append(eolApps, a.Name)
		}
		if a.VulnCounts["CRITICAL"] > 0 {
			critApps = append(critApps, a.Name)
		}
	}
	kevAppSet := map[string]bool{}
	for _, v := range vulns {
		if v.IsKEV {
			for _, br := range v.BlastRadius {
				if !kevAppSet[br.AppName] {
					kevAppSet[br.AppName] = true
					kevApps = append(kevApps, br.AppName)
				}
			}
		}
	}
	for _, c := range certs {
		lbl := fmt.Sprintf("%s (%s:%d)", c.SubjectCN, c.Hostname, c.Port)
		if c.IsExpired || c.Status == "expired" {
			expiredCerts = append(expiredCerts, lbl)
		} else if c.Status == "expiring_soon" || c.WeakAlgo {
			soonCerts = append(soonCerts, lbl)
		}
	}

	mkCtrl := func(id, art, title, status, metric, details string, affected []string) ComplianceControl {
		if affected == nil {
			affected = []string{}
		}
		return ComplianceControl{
			ID: id, Article: art, Title: title, Status: status,
			Metric: metric, Details: details, AffectedApps: affected,
		}
	}

	// Shared check builders
	inventoryFreshnessCtrl := func(id, art, title string) ComplianceControl {
		status := "PASS"
		if len(hosts) == 0 {
			status = "WARN"
		} else if len(staleHostNames) > 0 {
			status = "WARN"
		}
		return mkCtrl(id, art, title, status,
			fmt.Sprintf("%d/%d hosts reported <24h", freshHosts, len(hosts)),
			"Continuous agent discovery confirms live OS, process, and served-folder telemetry freshness.",
			staleHostNames)
	}

	sbomCoverageCtrl := func(id, art, title string) ComplianceControl {
		covered := len(apps) - len(noSBOMApps)
		status := "PASS"
		if len(apps) == 0 {
			status = "WARN"
		} else if len(noSBOMApps) > 0 {
			status = "FAIL"
		}
		return mkCtrl(id, art, title, status,
			fmt.Sprintf("%d/%d apps with CycloneDX 1.5 SBOM", covered, len(apps)),
			"Every production workload must maintain an accurate third-party library & OS package bill of materials.",
			noSBOMApps)
	}

	kevZeroCtrl := func(id, art, title string) ComplianceControl {
		status := "PASS"
		if ov.KEVCount > 0 {
			status = "FAIL"
		}
		return mkCtrl(id, art, title, status,
			fmt.Sprintf("%d active CISA KEVs", ov.KEVCount),
			"Actively exploited vulnerabilities (CISA KEV) require immediate emergency remediation.",
			kevApps)
	}

	critCVECtrl := func(id, art, title string) ComplianceControl {
		crit := ov.SeverityCounts["CRITICAL"]
		status := "PASS"
		if crit > 0 {
			status = "FAIL"
		}
		return mkCtrl(id, art, title, status,
			fmt.Sprintf("%d CRITICAL CVE instances", crit),
			"Critical severity CVEs must be patched within policy SLA across production workloads.",
			critApps)
	}

	eolCtrl := func(id, art, title string) ComplianceControl {
		status := "PASS"
		if ov.EOLProcesses > 0 || ov.EOLHosts > 0 {
			status = "FAIL"
		}
		return mkCtrl(id, art, title, status,
			fmt.Sprintf("%d EOL runtimes · %d EOL hosts", ov.EOLProcesses, ov.EOLHosts),
			"Unsupported End-of-Life runtimes and operating systems lack upstream security maintenance.",
			eolApps)
	}

	shadowOwnershipCtrl := func(id, art, title string) ComplianceControl {
		combined := append([]string{}, shadowApps...)
		for _, u := range unownedApps {
			if !containsStr(combined, u) {
				combined = append(combined, u)
			}
		}
		status := "PASS"
		if len(shadowApps) > 0 {
			status = "FAIL"
		} else if len(unownedApps) > 0 {
			status = "WARN"
		}
		return mkCtrl(id, art, title, status,
			fmt.Sprintf("%d shadow procs · %d unowned apps", ov.ShadowProcesses, len(unownedApps)),
			"All running software must map to a formal owning team & application identity.",
			combined)
	}

	tlsCtrl := func(id, art, title string) ComplianceControl {
		status := "PASS"
		affected := append([]string{}, expiredCerts...)
		if len(expiredCerts) > 0 {
			status = "FAIL"
		} else if len(soonCerts) > 0 {
			status = "WARN"
			affected = soonCerts
		}
		return mkCtrl(id, art, title, status,
			fmt.Sprintf("%d expired · %d expiring ≤14d (%d total certs)", len(expiredCerts), len(soonCerts), len(certs)),
			"TLS certificates protecting production endpoints must remain valid with modern cryptographic algorithms.",
			affected)
	}

	var (
		title    string
		controls []ComplianceControl
	)
	switch fw {
	case "pci-dss", "pci":
		fw = "pci-dss"
		title = "PCI-DSS v4.0 — Software Inventory, SBOM & Vulnerability Controls"
		controls = []ComplianceControl{
			inventoryFreshnessCtrl("PCI-2.4", "Req. 2.4", "Accurate & Current System Component Inventory"),
			sbomCoverageCtrl("PCI-6.3.2", "Req. 6.3.2", "Bespoke & Third-Party Software Component Inventory (SBOM)"),
			kevZeroCtrl("PCI-6.3.3-KEV", "Req. 6.3.3", "Zero Unresolved Actively Exploited Vulnerabilities (CISA KEV)"),
			critCVECtrl("PCI-6.3.3-CRIT", "Req. 6.3.3", "Critical Security Patches Applied Within 30-Day SLA"),
			eolCtrl("PCI-6.2", "Req. 6.2 / 6.3", "No End-of-Life Runtimes or Operating Systems"),
			tlsCtrl("PCI-4.2.1", "Req. 4.2.1", "Valid Strong Cryptography & TLS Certificates"),
		}
	case "iso27001", "iso":
		fw = "iso27001"
		title = "ISO/IEC 27001:2022 — Asset Inventory & Technical Vulnerability Management"
		controls = []ComplianceControl{
			inventoryFreshnessCtrl("ISO-A5.9-INV", "Annex A.5.9", "Continuous Live Information & ICT Asset Inventory"),
			shadowOwnershipCtrl("ISO-A5.9-OWN", "Annex A.5.9", "Formal Ownership Assigned (Zero Shadow IT)"),
			sbomCoverageCtrl("ISO-A8.8-SBOM", "Annex A.8.8", "Software Bill of Materials Coverage"),
			kevZeroCtrl("ISO-A8.8-KEV", "Annex A.8.8", "Actively Exploited Vulnerability Remediation (CISA KEV)"),
			eolCtrl("ISO-A8.8-EOL", "Annex A.8.8", "Lifecycle Management of Supported Software & OS"),
			tlsCtrl("ISO-A8.24", "Annex A.8.24", "Cryptographic Key & TLS Certificate Validity"),
		}
	case "nis2":
		fw = "nis2"
		title = "EU NIS2 Directive — Supply-Chain Security & Vulnerability Handling"
		controls = []ComplianceControl{
			inventoryFreshnessCtrl("NIS2-21A", "Art. 21(2)(a)", "Continuous ICT Risk & Asset Visibility"),
			sbomCoverageCtrl("NIS2-21D", "Art. 21(2)(d)", "Supply-Chain Dependency & CycloneDX SBOM Tracking"),
			kevZeroCtrl("NIS2-21E-KEV", "Art. 21(2)(e)", "Rapid Handling of Exploited Vulnerabilities (CISA KEV)"),
			eolCtrl("NIS2-21E-EOL", "Art. 21(2)(e)", "Elimination of Unsupported Legacy Software"),
			shadowOwnershipCtrl("NIS2-21G", "Art. 21(2)(g)", "Cyber Hygiene & Shadow Workload Governance"),
			tlsCtrl("NIS2-21H", "Art. 21(2)(h)", "Encryption & TLS Certificate Hygiene"),
		}
	default:
		fw = "dora"
		title = "EU DORA — Digital Operational Resilience Act (ICT Risk & Legacy Governance)"
		controls = []ComplianceControl{
			inventoryFreshnessCtrl("DORA-8.1", "Art. 8(1)", "Continuous Live ICT Asset & Runtime Identification"),
			shadowOwnershipCtrl("DORA-8.4", "Art. 8(4)", "Full Application Mapping & Zero Unmapped Shadow Workloads"),
			eolCtrl("DORA-8.7", "Art. 8(7)", "Legacy ICT Systems & End-of-Life Risk Governance"),
			sbomCoverageCtrl("DORA-9.2", "Art. 9(2)", "Software Component Transparency (CycloneDX 1.5 SBOMs)"),
			kevZeroCtrl("DORA-9.4-KEV", "Art. 9(4)", "Zero Unpatched Actively Exploited Vulnerabilities (CISA KEV)"),
			tlsCtrl("DORA-9.4-TLS", "Art. 9(4)", "Transport Encryption & Certificate Expiry Protection"),
		}
	}

	report := &ComplianceReport{
		Framework:     fw,
		Title:         title,
		GeneratedAt:   now.Format(time.RFC3339),
		TotalControls: len(controls),
		Controls:      controls,
	}
	points := 0
	for _, c := range controls {
		switch c.Status {
		case "PASS":
			report.PassedControls++
			points += 100
		case "WARN":
			report.WarnControls++
			points += 50
		default:
			report.FailedControls++
		}
	}
	if len(controls) > 0 {
		report.ScorePercent = points / len(controls)
	}

	// Compute tamper-evident SHA-256 digest over deterministic control evidence
	canonical, _ := json.Marshal(struct {
		Framework   string              `json:"framework"`
		GeneratedAt string              `json:"generated_at"`
		Score       int                 `json:"score"`
		Controls    []ComplianceControl `json:"controls"`
	}{report.Framework, report.GeneratedAt, report.ScorePercent, report.Controls})
	sum := sha256.Sum256(canonical)
	report.SHA256Digest = hex.EncodeToString(sum[:])
	report.MarkdownReport = renderComplianceMarkdown(report)
	return report
}

func renderComplianceMarkdown(r *ComplianceReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Karon Compliance Audit Evidence Pack — %s\n\n", strings.ToUpper(r.Framework))
	fmt.Fprintf(&sb, "- **Standard**: %s\n", r.Title)
	fmt.Fprintf(&sb, "- **Generated At (UTC)**: `%s`\n", r.GeneratedAt)
	fmt.Fprintf(&sb, "- **Overall Score**: **%d%%** (%d PASS · %d WARN · %d FAIL)\n", r.ScorePercent, r.PassedControls, r.WarnControls, r.FailedControls)
	fmt.Fprintf(&sb, "- **Evidence SHA-256 Digest**: `%s`\n\n", r.SHA256Digest)
	sb.WriteString("| Control | Article | Status | Live Metric | Findings |\n| :--- | :--- | :--- | :--- | :--- |\n")
	for _, c := range r.Controls {
		aff := "None"
		if len(c.AffectedApps) > 0 {
			aff = strings.Join(c.AffectedApps, ", ")
		}
		fmt.Fprintf(&sb, "| `%s` %s | %s | **%s** | %s | %s |\n", c.ID, c.Title, c.Article, c.Status, c.Metric, aff)
	}
	return sb.String()
}
