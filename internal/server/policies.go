package server

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// PolicyRule defines a single declarative runtime governance rule.
type PolicyRule struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name" json:"name"`
	Severity    string `yaml:"severity" json:"severity"` // critical, high, medium, low
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Type        string `yaml:"type" json:"type"` // no_kev_exposed, no_prod_eol, no_expiring_tls, no_high_risk_license, no_shadow_procs, require_provenance
	MaxDays     int    `yaml:"max_days,omitempty" json:"max_days,omitempty"`
	Environment string `yaml:"environment,omitempty" json:"environment,omitempty"`
	Criticality string `yaml:"criticality,omitempty" json:"criticality,omitempty"`
	Description string `yaml:"description" json:"description"`
}

// PolicyViolation captures one concrete policy failure tied to an application/host.
type PolicyViolation struct {
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	Severity    string `json:"severity"`
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	Team        string `json:"team"`
	Target      string `json:"target"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

// PolicyRuleResult summarizes PASS/FAIL status for one policy rule.
type PolicyRuleResult struct {
	Rule           PolicyRule        `json:"rule"`
	Status         string            `json:"status"` // PASS, FAIL
	ViolationCount int               `json:"violation_count"`
	Violations     []PolicyViolation `json:"violations"`
}

// PolicyEvaluationReport is returned by GET /api/v1/policies/evaluate for dashboards and CI/CD gates.
type PolicyEvaluationReport struct {
	OverallStatus   string             `json:"overall_status"` // PASS, FAIL
	FailOnThreshold string             `json:"fail_on"`
	PolicySource    string             `json:"policy_source"`
	EvaluatedAt     string             `json:"evaluated_at"`
	TotalRules      int                `json:"total_rules"`
	PassedRules     int                `json:"passed_rules"`
	FailedRules     int                `json:"failed_rules"`
	TotalViolations int                `json:"total_violations"`
	Results         []PolicyRuleResult `json:"results"`
}

// DefaultPolicyRules returns Karon's built-in enterprise runtime governance rules.
func DefaultPolicyRules() []PolicyRule {
	return []PolicyRule{
		{
			ID:          "no-kev-exposed",
			Name:        "Zero CISA KEV on Network/Internet-Exposed Apps",
			Severity:    "critical",
			Enabled:     true,
			Type:        "no_kev_exposed",
			Description: "Block or escalate any actively exploited CISA KEV vulnerability present on a network-listening application.",
		},
		{
			ID:          "no-prod-eol-runtimes",
			Name:        "Zero End-of-Life Runtimes in Production",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_prod_eol",
			Environment: "prod",
			Description: "Production workloads must run vendor-supported runtime cycles (no EOL Java 8, Node 18, Python 3.8, .NET 6, etc.).",
		},
		{
			ID:          "no-expiring-tls-14d",
			Name:        "No Expired or <14-Day Expiring TLS Certificates",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_expiring_tls",
			MaxDays:     14,
			Description: "All observed TLS/X.509 certificates must have at least 14 days remaining before expiry.",
		},
		{
			ID:          "no-high-risk-licenses-tier1",
			Name:        "No Strong Copyleft / Source-Available Licenses in Production",
			Severity:    "high",
			Enabled:     true,
			Type:        "no_high_risk_license",
			Environment: "prod",
			Description: "Flag AGPL, GPL, SSPL, and BSL/source-available libraries running in production workloads for legal review.",
		},
		{
			ID:          "no-shadow-unmapped",
			Name:        "Zero Unmapped Shadow Processes",
			Severity:    "medium",
			Enabled:     true,
			Type:        "no_shadow_procs",
			Description: "Every running process on managed hosts must map to a known application and owning team.",
		},
		{
			ID:          "require-git-provenance",
			Name:        "Verifiable Git / Build Provenance in Production",
			Severity:    "low",
			Enabled:     true,
			Type:        "require_provenance",
			Environment: "prod",
			Description: "Production workloads should expose traceable source repository or commit SHA metadata.",
		},
	}
}

// LoadPolicyRules loads custom YAML policy rules if path is set, falling back to DefaultPolicyRules.
func LoadPolicyRules(path string) ([]PolicyRule, string) {
	if strings.TrimSpace(path) == "" {
		return DefaultPolicyRules(), "built-in-enterprise-defaults"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return DefaultPolicyRules(), "built-in-enterprise-defaults"
	}
	var doc struct {
		Rules []PolicyRule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Rules) == 0 {
		return DefaultPolicyRules(), "built-in-enterprise-defaults"
	}
	return doc.Rules, path
}

// EvaluatePolicies runs declarative runtime governance rules against live discovered inventory.
func (s *Store) EvaluatePolicies(ctx context.Context, rules []PolicyRule, source, appFilter, failOn string) (*PolicyEvaluationReport, error) {
	if len(rules) == 0 {
		rules = DefaultPolicyRules()
	}
	if failOn == "" {
		failOn = "high"
	}
	failOn = strings.ToLower(strings.TrimSpace(failOn))

	apps, err := s.ListApps(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	appByID := map[string]AppSummary{}
	for _, a := range apps {
		appByID[a.ID] = a
	}

	procs, _ := s.queryProcesses(ctx, "")
	vulns, _ := s.ListVulnerabilities(ctx, "", "", appFilter)
	certs, _ := s.ListTLSCerts(ctx, appFilter)
	licSummary, _ := s.GetLicenseSummary(ctx, "high")

	matchesApp := func(aid string) bool {
		return appFilter == "" || strings.EqualFold(aid, appFilter)
	}
	matchesEnv := func(env, ruleEnv string) bool {
		return ruleEnv == "" || strings.EqualFold(env, ruleEnv)
	}

	report := &PolicyEvaluationReport{
		OverallStatus:   "PASS",
		FailOnThreshold: failOn,
		PolicySource:    source,
		EvaluatedAt:     time.Now().UTC().Format(time.RFC3339),
		Results:         make([]PolicyRuleResult, 0, len(rules)),
	}

	sevLevel := func(sev string) int {
		switch strings.ToLower(sev) {
		case "critical":
			return 4
		case "high":
			return 3
		case "medium":
			return 2
		default:
			return 1
		}
	}
	threshold := sevLevel(failOn)

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		report.TotalRules++
		res := PolicyRuleResult{
			Rule:       rule,
			Status:     "PASS",
			Violations: []PolicyViolation{},
		}

		switch rule.Type {
		case "no_kev_exposed":
			seen := map[string]bool{}
			for _, v := range vulns {
				if !v.IsKEV {
					continue
				}
				for _, br := range v.BlastRadius {
					if !matchesApp(br.AppID) || !matchesEnv(br.Environment, rule.Environment) {
						continue
					}
					if br.Exposure == "loopback" || br.Exposure == "none" {
						continue
					}
					k := br.AppID + "|" + v.ID
					if seen[k] {
						continue
					}
					seen[k] = true
					fix := br.FixedVersion
					if fix == "" {
						fix = "latest patched release"
					}
					expLabel := strings.TrimSuffix(firstNonEmpty(br.Exposure, "network"), "-exposed") + "-exposed"
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       br.AppID,
						AppName:     br.AppName,
						Environment: br.Environment,
						Team:        br.Team,
						Target:      fmt.Sprintf("%s (%s %s)", br.Hostname, br.PackageName, br.InstalledVersion),
						Message:     fmt.Sprintf("Actively exploited %s on %s workload", v.ID, expLabel),
						Remediation: fmt.Sprintf("Upgrade %s to %s immediately", br.PackageName, fix),
					})
				}
			}

		case "no_prod_eol":
			seen := map[string]bool{}
			for _, p := range procs {
				if !matchesApp(p.AppID) || !matchesEnv(p.Environment, rule.Environment) {
					continue
				}
				if p.EOLStatus != "eol" {
					continue
				}
				k := p.AppID + "|" + p.Runtime + "|" + p.RuntimeVersion
				if seen[k] {
					continue
				}
				seen[k] = true
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       p.AppID,
					AppName:     p.AppName,
					Environment: p.Environment,
					Team:        p.Team,
					Target:      fmt.Sprintf("%s · %s %s (%s)", p.Hostname, p.Runtime, p.RuntimeVersion, p.ServedDir),
					Message:     fmt.Sprintf("Runtime %s %s reached End-of-Life on %s", p.Runtime, p.RuntimeVersion, p.EOLDate),
					Remediation: fmt.Sprintf("Upgrade %s to supported cycle %s", p.Runtime, firstNonEmpty(p.LatestCycle, "current LTS")),
				})
			}

		case "no_expiring_tls":
			limit := rule.MaxDays
			if limit <= 0 {
				limit = 14
			}
			for _, c := range certs {
				if !matchesApp(c.AppID) || !matchesEnv(c.Environment, rule.Environment) {
					continue
				}
				if c.IsExpired || c.DaysUntilExpiry <= limit {
					msg := fmt.Sprintf("Certificate %s expires in %d day(s) (%s)", c.SubjectCN, c.DaysUntilExpiry, c.NotAfter)
					if c.IsExpired {
						msg = fmt.Sprintf("Certificate %s EXPIRED %d day(s) ago (%s)", c.SubjectCN, -c.DaysUntilExpiry, c.NotAfter)
					}
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       c.AppID,
						AppName:     c.AppName,
						Environment: c.Environment,
						Team:        appByID[c.AppID].Team,
						Target:      fmt.Sprintf("%s:%d (%s)", c.Hostname, c.Port, c.SubjectCN),
						Message:     msg,
						Remediation: "Renew X.509 certificate and reload TLS terminator",
					})
				}
			}

		case "no_high_risk_license":
			if licSummary != nil {
				for _, f := range licSummary.Findings {
					if f.Risk != "high" || !matchesApp(f.AppID) || !matchesEnv(f.Environment, rule.Environment) {
						continue
					}
					if rule.Criticality != "" && !strings.EqualFold(f.Criticality, rule.Criticality) {
						continue
					}
					res.Violations = append(res.Violations, PolicyViolation{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Severity:    rule.Severity,
						AppID:       f.AppID,
						AppName:     f.AppName,
						Environment: f.Environment,
						Team:        f.Team,
						Target:      fmt.Sprintf("%s@%s (%s)", f.PackageName, f.Version, f.Ecosystem),
						Message:     fmt.Sprintf("High-risk license %s — %s", f.License, f.Reason),
						Remediation: "Replace with permissive alternative (MIT/Apache-2.0) or record commercial license approval",
					})
				}
			}

		case "no_shadow_procs":
			for _, p := range procs {
				if !matchesApp(p.AppID) || !matchesEnv(p.Environment, rule.Environment) || !p.IsUnmapped {
					continue
				}
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       p.AppID,
					AppName:     p.AppName,
					Environment: p.Environment,
					Team:        p.Team,
					Target:      fmt.Sprintf("%s PID %d (%s)", p.Hostname, p.PID, p.ServedDir),
					Message:     fmt.Sprintf("Unmapped shadow process %s (%s %s) matched no app_mappings rule", p.Name, p.Runtime, p.RuntimeVersion),
					Remediation: "Assign owner in agent.yaml app_mappings or decommission forgotten workload",
				})
			}

		case "require_provenance":
			seen := map[string]bool{}
			appHasProv := map[string]bool{}
			for _, p := range procs {
				if p.GitRepo != "" || p.GitCommit != "" {
					appHasProv[p.AppID] = true
				}
			}
			for _, p := range procs {
				if !matchesApp(p.AppID) || !matchesEnv(p.Environment, rule.Environment) {
					continue
				}
				if appHasProv[p.AppID] || seen[p.AppID] {
					continue
				}
				seen[p.AppID] = true
				res.Violations = append(res.Violations, PolicyViolation{
					RuleID:      rule.ID,
					RuleName:    rule.Name,
					Severity:    rule.Severity,
					AppID:       p.AppID,
					AppName:     p.AppName,
					Environment: p.Environment,
					Team:        p.Team,
					Target:      fmt.Sprintf("%s (%s)", p.Hostname, p.ServedDir),
					Message:     "No Git repository or commit SHA provenance found on live workload",
					Remediation: "Embed git.properties / package.json repository / OCI source labels during CI build",
				})
			}
		}

		res.ViolationCount = len(res.Violations)
		if res.ViolationCount > 0 {
			res.Status = "FAIL"
			report.FailedRules++
			report.TotalViolations += res.ViolationCount
			if sevLevel(rule.Severity) >= threshold {
				report.OverallStatus = "FAIL"
			}
		} else {
			report.PassedRules++
		}
		report.Results = append(report.Results, res)
	}

	return report, nil
}
