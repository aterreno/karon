package server

import (
	"context"
	"sort"
	"strings"
)

// LicenseClassification describes the legal/supply-chain risk tier of an SPDX license string.
type LicenseClassification struct {
	License string `json:"license"`
	Risk    string `json:"risk"` // high, medium, low, unknown
	Reason  string `json:"reason"`
}

// LicenseFinding represents a concrete component carrying a notable software license.
type LicenseFinding struct {
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	Team        string `json:"team"`
	Criticality string `json:"criticality"`
	Hostname    string `json:"hostname"`
	PackageName string `json:"package_name"`
	Version     string `json:"version"`
	Ecosystem   string `json:"ecosystem"`
	SourceDir   string `json:"source_dir"`
	License     string `json:"license"`
	Risk        string `json:"risk"`
	Reason      string `json:"reason"`
}

// LicenseSummaryResponse aggregates org-wide software license distribution and copyleft/commercial risk findings.
type LicenseSummaryResponse struct {
	TotalComponents    int              `json:"total_components"`
	LicensedComponents int              `json:"licensed_components"`
	RiskCounts         map[string]int   `json:"risk_counts"`
	TopLicenses        []CountItem      `json:"top_licenses"`
	Findings           []LicenseFinding `json:"findings"`
}

// ClassifyLicenseRisk classifies an SPDX license ID or expression into high (strong copyleft / source-available),
// medium (weak copyleft), low (permissive), or unknown.
func ClassifyLicenseRisk(raw string) LicenseClassification {
	lic := strings.TrimSpace(raw)
	if lic == "" {
		return LicenseClassification{License: "", Risk: "unknown", Reason: "No SPDX license metadata detected"}
	}
	u := strings.ToUpper(lic)

	// Dual-licensed OR expressions (e.g. "MIT OR Apache-2.0", "MIT OR GPL-2.0") take the most permissive branch
	if strings.Contains(u, " OR ") {
		parts := strings.Split(u, " OR ")
		best := LicenseClassification{License: lic, Risk: "high", Reason: "Strong copyleft or commercial-restriction license"}
		rank := func(r string) int {
			switch r {
			case "low":
				return 1
			case "medium":
				return 2
			case "unknown":
				return 3
			default:
				return 4
			}
		}
		for _, p := range parts {
			c := classifySingleLicense(strings.Trim(strings.TrimSpace(p), "()"))
			if rank(c.Risk) < rank(best.Risk) {
				best = c
			}
		}
		best.License = lic
		return best
	}

	// Compound AND expressions take the strictest branch
	if strings.Contains(u, " AND ") {
		parts := strings.Split(u, " AND ")
		worst := LicenseClassification{License: lic, Risk: "low", Reason: "Permissive open-source license"}
		rank := func(r string) int {
			switch r {
			case "high":
				return 4
			case "medium":
				return 3
			case "unknown":
				return 2
			default:
				return 1
			}
		}
		for _, p := range parts {
			c := classifySingleLicense(strings.Trim(strings.TrimSpace(p), "()"))
			if rank(c.Risk) > rank(worst.Risk) {
				worst = c
			}
		}
		worst.License = lic
		return worst
	}

	c := classifySingleLicense(strings.Trim(u, "()"))
	c.License = lic
	return c
}

func classifySingleLicense(u string) LicenseClassification {
	switch {
	// Strong network copyleft & source-available commercial-restriction licenses
	case strings.Contains(u, "AGPL"):
		return LicenseClassification{Risk: "high", Reason: "Strong network copyleft (AGPL) — triggers source disclosure for SaaS/networked apps"}
	case strings.Contains(u, "SSPL"):
		return LicenseClassification{Risk: "high", Reason: "Server Side Public License (SSPL) — commercial/cloud service restriction"}
	case strings.Contains(u, "BUSL") || strings.Contains(u, "BSL-1"):
		return LicenseClassification{Risk: "high", Reason: "Business Source License (BSL) — non-OSI source-available production restriction"}
	case strings.Contains(u, "ELASTIC-2"):
		return LicenseClassification{Risk: "high", Reason: "Elastic License 2.0 — source-available production restriction"}
	case strings.Contains(u, "CPAL") || strings.Contains(u, "OSL-3"):
		return LicenseClassification{Risk: "high", Reason: "Network reciprocal license — legal review required"}
	case strings.Contains(u, "GPL") && !strings.Contains(u, "LGPL") && !strings.Contains(u, "CLASSPath") && !strings.Contains(u, "WITH CLASSPATH-EXCEPTION"):
		return LicenseClassification{Risk: "high", Reason: "Strong copyleft (GPL) — review linking/distribution obligations"}

	// Weak / file-level copyleft
	case strings.Contains(u, "LGPL"):
		return LicenseClassification{Risk: "medium", Reason: "Weak copyleft (LGPL) — safe if dynamically linked; review static bundling"}
	case strings.Contains(u, "MPL-") || strings.Contains(u, "EPL-") || strings.Contains(u, "CDDL") || strings.Contains(u, "EUPL") || strings.Contains(u, "CC-BY-SA"):
		return LicenseClassification{Risk: "medium", Reason: "File-level weak copyleft — modifications to covered files must remain open"}

	// Standard permissive licenses
	case u == "MIT" || strings.HasPrefix(u, "MIT-") ||
		strings.HasPrefix(u, "APACHE") ||
		strings.HasPrefix(u, "BSD") ||
		u == "ISC" || u == "0BSD" || u == "UNLICENSE" || u == "ZLIB" ||
		strings.HasPrefix(u, "PSF") || strings.HasPrefix(u, "ARTISTIC") ||
		strings.HasPrefix(u, "CC0") || u == "WTFPL" || u == "BLUEOAK-1.0.0" ||
		strings.Contains(u, "CLASSPATH-EXCEPTION"):
		return LicenseClassification{Risk: "low", Reason: "Permissive open-source license"}

	default:
		return LicenseClassification{Risk: "unknown", Reason: "Non-standard or unverified license identifier"}
	}
}

// GetLicenseSummary returns org-wide open-source license risk metrics and actionable findings.
func (s *Store) GetLicenseSummary(ctx context.Context, riskFilter string) (*LicenseSummaryResponse, error) {
	resp := &LicenseSummaryResponse{
		RiskCounts:  map[string]int{"high": 0, "medium": 0, "low": 0, "unknown": 0},
		TopLicenses: []CountItem{},
		Findings:    []LicenseFinding{},
	}

	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE type != 'operating-system'`).Scan(&resp.TotalComponents)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE type != 'operating-system' AND license_id != ''`).Scan(&resp.LicensedComponents)

	if rows, err := s.query(ctx, `
		SELECT license_risk, COUNT(*)
		FROM components
		WHERE type != 'operating-system'
		GROUP BY license_risk
	`); err == nil {
		for rows.Next() {
			var risk string
			var cnt int
			if rows.Scan(&risk, &cnt) == nil {
				if risk == "" {
					risk = "unknown"
				}
				resp.RiskCounts[risk] += cnt
			}
		}
		rows.Close()
	}

	if rows, err := s.query(ctx, `
		SELECT license_id, COUNT(*) AS cnt
		FROM components
		WHERE license_id != ''
		GROUP BY license_id
		ORDER BY cnt DESC, license_id ASC
		LIMIT 12
	`); err == nil {
		for rows.Next() {
			var lic string
			var cnt int
			if rows.Scan(&lic, &cnt) == nil {
				resp.TopLicenses = append(resp.TopLicenses, CountItem{Label: lic, Count: cnt})
			}
		}
		rows.Close()
	}

	where := `WHERE c.license_id != ''`
	var args []any
	rf := strings.ToLower(strings.TrimSpace(riskFilter))
	if rf != "" && rf != "all" {
		where += ` AND c.license_risk = ?`
		args = append(args, rf)
	}

	rows, err := s.query(ctx, `
		SELECT c.app_id, a.name, a.environment, a.team, a.criticality, h.hostname,
		       c.name, c.version, c.ecosystem, c.source_dir, c.license_id, c.license_risk
		FROM components c
		JOIN apps a ON c.app_id = a.id
		JOIN hosts h ON c.host_id = h.id
		`+where+`
		ORDER BY CASE c.license_risk WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
		         a.criticality ASC, a.name ASC, c.name ASC
		LIMIT 300
	`, args...)
	if err != nil {
		return resp, err
	}
	defer rows.Close()

	seen := map[string]bool{}
	for rows.Next() {
		var f LicenseFinding
		if err := rows.Scan(
			&f.AppID, &f.AppName, &f.Environment, &f.Team, &f.Criticality, &f.Hostname,
			&f.PackageName, &f.Version, &f.Ecosystem, &f.SourceDir, &f.License, &f.Risk,
		); err != nil {
			return resp, err
		}
		k := f.AppID + "|" + f.PackageName + "|" + f.Version + "|" + f.License
		if seen[k] {
			continue
		}
		seen[k] = true
		f.Reason = ClassifyLicenseRisk(f.License).Reason
		resp.Findings = append(resp.Findings, f)
	}

	// Ensure stable deterministic order
	sort.SliceStable(resp.Findings, func(i, j int) bool {
		rank := func(r string) int {
			switch r {
			case "high":
				return 1
			case "medium":
				return 2
			case "low":
				return 3
			default:
				return 4
			}
		}
		ri, rj := rank(resp.Findings[i].Risk), rank(resp.Findings[j].Risk)
		if ri != rj {
			return ri < rj
		}
		return resp.Findings[i].AppName < resp.Findings[j].AppName
	})

	return resp, nil
}
