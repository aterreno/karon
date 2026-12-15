package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

func marshalCleanJSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "{}"
	}
	return strings.TrimRight(buf.String(), "\n")
}

// RenovatePackageRule models one Mend Renovate packageRules entry generated from live Karon telemetry.
type RenovatePackageRule struct {
	Description       string   `json:"description,omitempty"`
	MatchDatasources  []string `json:"matchDatasources,omitempty"`
	MatchPackageNames []string `json:"matchPackageNames,omitempty"`
	MatchDepTypes     []string `json:"matchDepTypes,omitempty"`
	AllowedVersions   string   `json:"allowedVersions,omitempty"`
	GroupName         string   `json:"groupName,omitempty"`
	Labels            []string `json:"labels,omitempty"`
	PRPriority        int      `json:"prPriority,omitempty"`
	Schedule          []string `json:"schedule,omitempty"`
	Automerge         *bool    `json:"automerge,omitempty"`
	Enabled           *bool    `json:"enabled,omitempty"`
	PRBodyNotes       []string `json:"prBodyNotes,omitempty"`
}

// RenovateConfig is a valid drop-in Mend Renovate renovate.json configuration tailored to one live application.
type RenovateConfig struct {
	Schema              string                `json:"$schema"`
	Description         string                `json:"description"`
	Extends             []string              `json:"extends"`
	Labels              []string              `json:"labels"`
	DependencyDashboard bool                  `json:"dependencyDashboard"`
	PRConcurrentLimit   int                   `json:"prConcurrentLimit"`
	VulnerabilityAlerts map[string]any        `json:"vulnerabilityAlerts"`
	PackageRules        []RenovatePackageRule `json:"packageRules"`
}

// AIFixKit bundles a tailored Mend Renovate config plus ready-to-paste Claude Code and GitHub Copilot prompts.
type AIFixKit struct {
	AppID              string         `json:"app_id"`
	AppName            string         `json:"app_name"`
	Environment        string         `json:"environment"`
	GitRepo            string         `json:"git_repo,omitempty"`
	GitCommit          string         `json:"git_commit,omitempty"`
	GeneratedAt        string         `json:"generated_at"`
	ActionCount        int            `json:"action_count"`
	VEXSkippedCount    int            `json:"vex_skipped_count"`
	HighRiskLicCount   int            `json:"high_risk_license_count"`
	PostureIssueCount  int            `json:"posture_issue_count"`
	RenovateConfig     RenovateConfig `json:"renovate_config"`
	RenovateJSON       string         `json:"renovate_json"`
	ClaudeCodePrompt   string         `json:"claude_code_prompt"`
	CopilotPrompt      string         `json:"copilot_prompt"`
	VerificationScript string         `json:"verification_script"`
}

type fixTarget struct {
	CVEID      string
	Severity   string
	IsKEV      bool
	EPSS       float64
	Package    string
	Installed  string
	Fixed      string
	Ecosystem  string
	Datasource string
	ServedDir  string
}

type licenseFixItem struct {
	Name        string
	Version     string
	Ecosystem   string
	License     string
	Replacement string
}

// GenerateAIFixKit builds a production-grounded Mend Renovate config + Claude Code & GitHub Copilot fix prompts
// strictly excluding host IPs, raw process cmdlines, and credentials.
func (s *Store) GenerateAIFixKit(ctx context.Context, appID string) (*AIFixKit, error) {
	detail, err := s.GetAppDetail(ctx, appID)
	if err != nil {
		return nil, err
	}
	postureRep, _ := s.GetPostureSummary(ctx, "", appID)
	activeVEX, _ := s.ActiveVEXMap(ctx)

	a := detail.App
	var gitRepo, gitCommit, imageRef string
	eolRuntimes := []string{}
	seenEOL := map[string]bool{}
	servedDirs := []string{}
	seenDir := map[string]bool{}
	ecosystems := map[string]bool{}

	for _, p := range detail.Processes {
		if gitRepo == "" && p.GitRepo != "" {
			gitRepo = p.GitRepo
		}
		if gitCommit == "" && p.GitCommit != "" {
			gitCommit = p.GitCommit
		}
		if imageRef == "" && p.ImageRef != "" {
			imageRef = p.ImageRef
		}
		if p.ServedDir != "" && !seenDir[p.ServedDir] {
			seenDir[p.ServedDir] = true
			servedDirs = append(servedDirs, p.ServedDir)
		}
		if p.EOLStatus == "eol" {
			key := p.Runtime + " " + p.RuntimeVersion
			if !seenEOL[key] {
				seenEOL[key] = true
				target := firstNonEmpty(p.LatestCycle, "current LTS")
				eolRuntimes = append(eolRuntimes, fmt.Sprintf("%s %s (EOL %s) -> upgrade to %s", p.Runtime, p.RuntimeVersion, p.EOLDate, target))
			}
		}
	}

	// Collect actionable CVEs (skipping active OpenVEX not_affected / risk_accepted noise!)
	var targets []fixTarget
	seenPkgCVE := map[string]bool{}
	vexSkipped := 0
	for _, v := range detail.Vulnerabilities {
		if st, ok := activeVEX[v.ID+"|"+appID]; ok && st.IsSuppressing() {
			vexSkipped++
			continue
		}
		for _, br := range v.BlastRadius {
			if br.AppID != appID {
				continue
			}
			k := v.ID + "|" + br.PackageName
			if seenPkgCVE[k] {
				continue
			}
			seenPkgCVE[k] = true
			ds := renovateDatasource(br.Ecosystem)
			if br.Ecosystem != "" {
				ecosystems[br.Ecosystem] = true
			}
			targets = append(targets, fixTarget{
				CVEID:      v.ID,
				Severity:   strings.ToUpper(v.Severity),
				IsKEV:      v.IsKEV,
				EPSS:       v.EPSSScore,
				Package:    br.PackageName,
				Installed:  br.InstalledVersion,
				Fixed:      br.FixedVersion,
				Ecosystem:  br.Ecosystem,
				Datasource: ds,
				ServedDir:  br.SourceDir,
			})
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].IsKEV != targets[j].IsKEV {
			return targets[i].IsKEV
		}
		if targets[i].Severity != targets[j].Severity {
			return severityWeight(targets[i].Severity) > severityWeight(targets[j].Severity)
		}
		return targets[i].Package < targets[j].Package
	})

	// Collect high-risk licenses
	var highLic []licenseFixItem
	seenLic := map[string]bool{}
	for _, c := range detail.Components {
		if c.Ecosystem != "" {
			ecosystems[c.Ecosystem] = true
		}
		if c.LicenseRisk == "high" && c.License != "" {
			k := c.Name + "|" + c.License
			if seenLic[k] {
				continue
			}
			seenLic[k] = true
			highLic = append(highLic, licenseFixItem{
				Name:        c.Name,
				Version:     c.Version,
				Ecosystem:   c.Ecosystem,
				License:     c.License,
				Replacement: suggestPermissiveAlternative(c.Name, c.License),
			})
		}
	}

	var postureFindings []SecurityFindingView
	if postureRep != nil {
		postureFindings = postureRep.Findings
	}

	// 1. Build production-grounded Mend Renovate config (renovate.json)
	boolFalse := false
	pkgRules := []RenovatePackageRule{}

	// P0 KEV / Critical rules
	for _, t := range targets {
		if !t.IsKEV && t.Severity != "CRITICAL" {
			continue
		}
		labels := []string{"security", "karon-p0"}
		if t.IsKEV {
			labels = append(labels, "cisa-kev")
		}
		note := fmt.Sprintf("Karon Live Prod Alert (%s): %s detected in %s (`%s` -> `%s`).",
			t.Severity, t.CVEID, firstNonEmpty(t.ServedDir, a.Name), t.Installed, firstNonEmpty(t.Fixed, "latest patched"))
		rule := RenovatePackageRule{
			Description:       fmt.Sprintf("P0 Priority Security Fix for %s (%s)", t.Package, t.CVEID),
			MatchPackageNames: []string{t.Package},
			Labels:            labels,
			PRPriority:        100,
			Schedule:          []string{"at any time"},
			Automerge:         &boolFalse,
			PRBodyNotes:       []string{note},
		}
		if t.Datasource != "" {
			rule.MatchDatasources = []string{t.Datasource}
		}
		if t.Fixed != "" {
			rule.AllowedVersions = ">=" + t.Fixed
		}
		pkgRules = append(pkgRules, rule)
	}

	// Grouped High/Medium security fixes
	var highMedPkgs []string
	var highMedNotes []string
	seenHM := map[string]bool{}
	for _, t := range targets {
		if t.IsKEV || t.Severity == "CRITICAL" {
			continue
		}
		if !seenHM[t.Package] {
			seenHM[t.Package] = true
			highMedPkgs = append(highMedPkgs, t.Package)
		}
		highMedNotes = append(highMedNotes, fmt.Sprintf("- `%s` (`%s` -> `%s`) fixes %s (%s)",
			t.Package, t.Installed, firstNonEmpty(t.Fixed, "latest"), t.CVEID, t.Severity))
	}
	if len(highMedPkgs) > 0 {
		pkgRules = append(pkgRules, RenovatePackageRule{
			Description:       "Karon Live Production Security Upgrades (High/Medium CVEs)",
			MatchPackageNames: highMedPkgs,
			GroupName:         "karon-security-upgrades",
			Labels:            []string{"security", "karon-cve"},
			PRPriority:        50,
			Schedule:          []string{"before 9am on monday"},
			PRBodyNotes:       highMedNotes,
		})
	}

	// High-Risk License Guardrail rules (block silent Renovate bumps on AGPL/BSL/SSPL)
	for _, hl := range highLic {
		rule := RenovatePackageRule{
			Description:       fmt.Sprintf("Legal Guardrail: %s uses %s — replace instead of auto-bumping", hl.Name, hl.License),
			MatchPackageNames: []string{hl.Name},
			Enabled:           &boolFalse,
			Labels:            []string{"license-risk", "legal-review"},
			PRBodyNotes:       []string{fmt.Sprintf("Blocked by Karon License Governance (%s). %s", hl.License, hl.Replacement)},
		}
		if ds := renovateDatasource(hl.Ecosystem); ds != "" {
			rule.MatchDatasources = []string{ds}
		}
		pkgRules = append(pkgRules, rule)
	}

	// EOL Runtime base-image / toolchain modernization reminder rule
	if len(eolRuntimes) > 0 {
		pkgRules = append(pkgRules, RenovatePackageRule{
			Description: "Karon EOL Runtime Modernization — prioritize base image & toolchain upgrades",
			MatchDatasources: []string{"docker", "java-version", "node-version", "python-version", "dotnet-sdk"},
			GroupName:   "karon-eol-runtime-modernization",
			Labels:      []string{"modernization", "karon-eol"},
			PRPriority:  80,
			PRBodyNotes: eolRuntimes,
		})
	}

	// Default noise-control rule so teams focus on Karon-verified risks first
	pkgRules = append(pkgRules, RenovatePackageRule{
		Description: "Batch routine non-security minor/patch updates weekly to minimize PR fatigue",
		GroupName:   "routine-weekly-dependencies",
		Schedule:    []string{"on monday before 7am"},
		PRPriority:  10,
	})

	renovateCfg := RenovateConfig{
		Schema:              "https://docs.renovatebot.com/renovate-schema.json",
		Description:         fmt.Sprintf("Production-grounded Mend Renovate config generated by Karon for %s (%s)", a.Name, a.Environment),
		Extends:             []string{"config:recommended", ":dependencyDashboard"},
		Labels:              []string{"dependencies", "karon-runtime-verified"},
		DependencyDashboard: true,
		PRConcurrentLimit:   5,
		VulnerabilityAlerts: map[string]any{
			"enabled": true,
			"labels":  []string{"security", "karon-cve"},
		},
		PackageRules: pkgRules,
	}
	renovateStr := marshalCleanJSON(renovateCfg)

	// 2. Build Claude Code prompt (XML-structured, grounded in live prod evidence, zero secrets/IPs)
	claudePrompt := buildClaudeCodePrompt(a, gitRepo, gitCommit, servedDirs, targets, eolRuntimes, highLic, postureFindings, vexSkipped)

	// 3. Build GitHub Copilot prompt (concise PR/workspace oriented)
	copilotPrompt := buildCopilotPrompt(a, gitRepo, targets, eolRuntimes, highLic, postureFindings)

	// 4. Build local/CI verification script
	verifyCmd := fmt.Sprintf(`# Verify fixes locally with Karon Pre-Deploy CI Gate before opening PR:
karon-agent --scan-image="dir:." --server="${KARON_SERVER_URL:-http://localhost:8080}" --app="%s" --env="%s" --policy-fail-on=high`, a.Name, a.Environment)

	return &AIFixKit{
		AppID:              a.ID,
		AppName:            a.Name,
		Environment:        a.Environment,
		GitRepo:            gitRepo,
		GitCommit:          gitCommit,
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339),
		ActionCount:        len(targets) + len(eolRuntimes) + len(highLic) + len(postureFindings),
		VEXSkippedCount:    vexSkipped,
		HighRiskLicCount:   len(highLic),
		PostureIssueCount:  len(postureFindings),
		RenovateConfig:     renovateCfg,
		RenovateJSON:       renovateStr,
		ClaudeCodePrompt:   claudePrompt,
		CopilotPrompt:      copilotPrompt,
		VerificationScript: verifyCmd,
	}, nil
}

func buildClaudeCodePrompt(
	a AppSummary,
	gitRepo, gitCommit string,
	servedDirs []string,
	targets []fixTarget,
	eolRuntimes []string,
	highLic []licenseFixItem,
	posture []SecurityFindingView,
	vexSkipped int,
) string {
	var b strings.Builder
	b.WriteString("<context>\n")
	fmt.Fprintf(&b, "You are remediating live production security, End-of-Life, and supply-chain risks discovered by Karon Runtime Atlas for service `%s` (environment: `%s`, criticality: `%s`, team: `%s`).\n",
		a.Name, a.Environment, a.Criticality, firstNonEmpty(a.Team, "engineering"))
	if gitRepo != "" {
		fmt.Fprintf(&b, "Repository: %s", gitRepo)
		if gitCommit != "" {
			fmt.Fprintf(&b, " (live prod commit: `%s`)", gitCommit)
		}
		b.WriteString("\n")
	}
	if len(servedDirs) > 0 {
		fmt.Fprintf(&b, "Live served path(s): `%s`\n", strings.Join(servedDirs, "`, `"))
	}
	if vexSkipped > 0 {
		fmt.Fprintf(&b, "Note: %d CVE(s) already triaged as OpenVEX `not_affected`/`risk_accepted` have been automatically excluded.\n", vexSkipped)
	}
	b.WriteString("</context>\n\n<tasks>\n")

	step := 1
	if len(targets) > 0 {
		fmt.Fprintf(&b, "%d. Upgrade vulnerable production dependencies in lockfiles and manifests:\n", step)
		step++
		for _, t := range targets {
			kevTag := ""
			if t.IsKEV {
				kevTag = " [CISA KEV - EXPLOITED]"
			}
			fmt.Fprintf(&b, "   - `%s`: `%s` -> `%s` (%s, fixes %s%s)\n",
				t.Package, t.Installed, firstNonEmpty(t.Fixed, "latest patched"), t.Ecosystem, t.CVEID, kevTag)
		}
	}
	if len(eolRuntimes) > 0 {
		fmt.Fprintf(&b, "%d. Modernize End-of-Life runtime(s) in Dockerfile / build config / CI workflow:\n", step)
		step++
		for _, eol := range eolRuntimes {
			fmt.Fprintf(&b, "   - %s\n", eol)
		}
	}
	if len(highLic) > 0 {
		fmt.Fprintf(&b, "%d. Replace or isolate high-risk copyleft/source-available dependencies:\n", step)
		step++
		for _, hl := range highLic {
			fmt.Fprintf(&b, "   - `%s@%s` (%s): %s\n", hl.Name, hl.Version, hl.License, hl.Replacement)
		}
	}
	if len(posture) > 0 {
		fmt.Fprintf(&b, "%d. Fix live runtime hardening misconfigurations:\n", step)
		step++
		for _, f := range posture {
			fmt.Fprintf(&b, "   - [%s] %s — %s\n", f.Severity, f.Title, f.Remediation)
		}
	}
	if step == 1 {
		b.WriteString("1. Review dependency lockfiles and commit Karon's generated `renovate.json` to keep future updates prioritized automatically.\n")
	}

	b.WriteString("</tasks>\n\n<constraints>\n")
	b.WriteString("- Preserve existing API contracts and keep diff minimal, reviewable, and well-tested.\n")
	b.WriteString("- Update lockfiles cleanly (`package-lock.json`, `pom.xml`, `go.mod`, `requirements.txt`, `*.csproj`) rather than suppressing vulnerabilities.\n")
	b.WriteString("- Check for breaking changes across major version bumps and update affected call sites + unit tests.\n")
	b.WriteString("- Never hardcode secrets or debug flags into Dockerfiles, scripts, or manifests.\n")
	b.WriteString("</constraints>\n\n<verification>\n")
	b.WriteString("- Run the project's full test suite and build cleanly.\n")
	b.WriteString("- Summarize each upgraded package/runtime, any breaking-change adjustments, and test output in the PR description.\n")
	b.WriteString("</verification>\n")
	return b.String()
}

func buildCopilotPrompt(
	a AppSummary,
	gitRepo string,
	targets []fixTarget,
	eolRuntimes []string,
	highLic []licenseFixItem,
	posture []SecurityFindingView,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "@workspace Help me create a clean, minimal PR to fix live production findings reported by Karon for `%s` (%s).\n", a.Name, a.Environment)
	if gitRepo != "" {
		fmt.Fprintf(&b, "Repo: %s\n", gitRepo)
	}
	b.WriteString("\nChanges needed:\n")
	if len(targets) > 0 {
		for _, t := range targets {
			tag := t.Severity
			if t.IsKEV {
				tag = "CRITICAL / CISA KEV"
			}
			fmt.Fprintf(&b, "- Upgrade `%s` from `%s` to `%s` (%s — %s)\n",
				t.Package, t.Installed, firstNonEmpty(t.Fixed, "latest"), t.CVEID, tag)
		}
	}
	for _, eol := range eolRuntimes {
		fmt.Fprintf(&b, "- Runtime modernization: %s (update Dockerfile / build config)\n", eol)
	}
	for _, hl := range highLic {
		fmt.Fprintf(&b, "- License risk (`%s`): replace `%s@%s` (%s)\n", hl.License, hl.Name, hl.Version, hl.Replacement)
	}
	for _, f := range posture {
		fmt.Fprintf(&b, "- Hardening (`%s`): %s\n", f.CheckID, f.Remediation)
	}
	if len(targets) == 0 && len(eolRuntimes) == 0 && len(highLic) == 0 && len(posture) == 0 {
		b.WriteString("- Add Karon's generated `renovate.json` to keep dependency updates prioritized by production risk.\n")
	}
	b.WriteString("\nPlease:\n1. Inspect affected manifest/lockfile entries and code call sites.\n2. Propose exact edits (handling any breaking API changes).\n3. Add or update unit tests and list the exact verification commands to run before merging.\n")
	return b.String()
}

func renovateDatasource(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "maven":
		return "maven"
	case "npm":
		return "npm"
	case "pypi":
		return "pypi"
	case "go":
		return "go"
	case "nuget":
		return "nuget"
	case "crates.io", "cargo":
		return "crate"
	case "packagist", "composer":
		return "packagist"
	case "rubygems", "bundler":
		return "rubygems"
	default:
		return ""
	}
}

func severityWeight(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	default:
		return 1
	}
}

func suggestPermissiveAlternative(pkgName, license string) string {
	low := strings.ToLower(pkgName)
	switch {
	case strings.Contains(low, "itext"):
		return "Replace with permissive Apache-2.0 `org.apache.pdfbox:pdfbox` or LGPL/MPL `com.github.librepdf:openpdf`."
	case strings.Contains(low, "redis") || strings.Contains(low, "poscache"):
		return "Migrate to BSD-3-Clause `Valkey` / `StackExchange.Redis` client or confirm commercial enterprise license entitlement."
	case strings.Contains(low, "mysql"):
		return "Evaluate MariaDB Connector/J (LGPL) or PostgreSQL JDBC (BSD-2-Clause) if GPL linking applies."
	default:
		return fmt.Sprintf("Replace %s dependency with a permissive (MIT / Apache-2.0 / BSD) alternative or document legal sign-off.", license)
	}
}

// GenerateOrgRenovatePreset builds a shared organization-wide Mend Renovate config preset
// (served at GET /api/v1/renovate-preset.json) so any repository can inherit live fleet P0 CVE pins,
// high-risk license blocks, and EOL runtime upgrade priorities via:
//
//	"extends": ["https://karon.internal:8080/api/v1/renovate-preset.json"]
func (s *Store) GenerateOrgRenovatePreset(ctx context.Context, teamFilter string, allowedTeams []string) (*RenovateConfig, string, error) {
	teamAllowed := func(team string) bool {
		if teamFilter != "" && !strings.EqualFold(strings.TrimSpace(team), strings.TrimSpace(teamFilter)) {
			return false
		}
		if len(allowedTeams) == 0 {
			return true
		}
		for _, a := range allowedTeams {
			if strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(team)) {
				return true
			}
		}
		return false
	}

	vulns, err := s.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		return nil, "", err
	}
	activeVEX, _ := s.ActiveVEXMap(ctx)
	licSummary, _ := s.GetLicenseSummary(ctx, "high")
	legacyProcs, _ := s.ListLegacyRadar(ctx)

	type orgCVEPin struct {
		Package    string
		Datasource string
		Fixed      string
		Severity   string
		IsKEV      bool
		CVEs       map[string]bool
		Apps       map[string]bool
	}
	p0Pins := map[string]*orgCVEPin{}
	highMedPkgs := map[string]bool{}
	highMedNotes := []string{}
	seenHMNote := map[string]bool{}

	for _, v := range vulns {
		for _, br := range v.BlastRadius {
			if !teamAllowed(br.Team) {
				continue
			}
			if st, ok := activeVEX[v.ID+"|"+br.AppID]; ok && st.IsSuppressing() {
				continue
			}
			sev := strings.ToUpper(v.Severity)
			if v.IsKEV || sev == "CRITICAL" {
				key := br.Ecosystem + "|" + br.PackageName
				pin := p0Pins[key]
				if pin == nil {
					pin = &orgCVEPin{
						Package:    br.PackageName,
						Datasource: renovateDatasource(br.Ecosystem),
						Fixed:      br.FixedVersion,
						Severity:   sev,
						IsKEV:      v.IsKEV,
						CVEs:       map[string]bool{},
						Apps:       map[string]bool{},
					}
					p0Pins[key] = pin
				}
				if v.IsKEV {
					pin.IsKEV = true
				}
				if br.FixedVersion != "" && (pin.Fixed == "" || br.FixedVersion > pin.Fixed) {
					pin.Fixed = br.FixedVersion
				}
				pin.CVEs[v.ID] = true
				pin.Apps[br.AppName] = true
			} else {
				highMedPkgs[br.PackageName] = true
				nk := br.PackageName + "|" + v.ID
				if !seenHMNote[nk] {
					seenHMNote[nk] = true
					highMedNotes = append(highMedNotes, fmt.Sprintf("- `%s` -> `%s` fixes %s (%s)",
						br.PackageName, firstNonEmpty(br.FixedVersion, "latest"), v.ID, sev))
				}
			}
		}
	}

	boolFalse := false
	rules := []RenovatePackageRule{}

	// 1. Fleet-wide P0 CISA KEV & Critical CVE pins (sorted deterministically)
	p0Keys := make([]string, 0, len(p0Pins))
	for k := range p0Pins {
		p0Keys = append(p0Keys, k)
	}
	sort.Strings(p0Keys)
	for _, k := range p0Keys {
		pin := p0Pins[k]
		cveList := make([]string, 0, len(pin.CVEs))
		for id := range pin.CVEs {
			cveList = append(cveList, id)
		}
		sort.Strings(cveList)
		appList := make([]string, 0, len(pin.Apps))
		for name := range pin.Apps {
			appList = append(appList, name)
		}
		sort.Strings(appList)
		labels := []string{"security", "karon-org-p0"}
		if pin.IsKEV {
			labels = append(labels, "cisa-kev")
		}
		rule := RenovatePackageRule{
			Description:       fmt.Sprintf("Org P0 Security Pin: %s (%s)", pin.Package, strings.Join(cveList, ", ")),
			MatchPackageNames: []string{pin.Package},
			Labels:            labels,
			PRPriority:        100,
			Schedule:          []string{"at any time"},
			Automerge:         &boolFalse,
			PRBodyNotes: []string{
				fmt.Sprintf("Karon Live Fleet Alert: %s detected across %d production service(s): %s.",
					strings.Join(cveList, ", "), len(appList), strings.Join(appList, ", ")),
			},
		}
		if pin.Datasource != "" {
			rule.MatchDatasources = []string{pin.Datasource}
		}
		if pin.Fixed != "" {
			rule.AllowedVersions = ">=" + pin.Fixed
		}
		rules = append(rules, rule)
	}

	// 2. Grouped High/Medium security fixes across fleet
	if len(highMedPkgs) > 0 {
		pkgs := make([]string, 0, len(highMedPkgs))
		for p := range highMedPkgs {
			pkgs = append(pkgs, p)
		}
		sort.Strings(pkgs)
		sort.Strings(highMedNotes)
		if len(highMedNotes) > 25 {
			highMedNotes = highMedNotes[:25]
		}
		rules = append(rules, RenovatePackageRule{
			Description:       "Karon Fleet Security Upgrades (High/Medium CVEs active in production)",
			MatchPackageNames: pkgs,
			GroupName:         "karon-org-security-upgrades",
			Labels:            []string{"security", "karon-cve"},
			PRPriority:        50,
			Schedule:          []string{"before 9am on monday"},
			PRBodyNotes:       highMedNotes,
		})
	}

	// 3. Org-Wide High-Risk License Guardrails (AGPL/BSL/SSPL)
	if licSummary != nil {
		seenLicPkg := map[string]bool{}
		for _, f := range licSummary.Findings {
			if !teamAllowed(f.Team) || f.Risk != "high" || f.PackageName == "" {
				continue
			}
			key := f.Ecosystem + "|" + f.PackageName
			if seenLicPkg[key] {
				continue
			}
			seenLicPkg[key] = true
			rule := RenovatePackageRule{
				Description:       fmt.Sprintf("Org Legal Guardrail: %s (%s) — replace instead of auto-bumping", f.PackageName, f.License),
				MatchPackageNames: []string{f.PackageName},
				Enabled:           &boolFalse,
				Labels:            []string{"license-risk", "legal-review"},
				PRBodyNotes: []string{
					fmt.Sprintf("Blocked org-wide by Karon License Governance (%s). %s", f.License, suggestPermissiveAlternative(f.PackageName, f.License)),
				},
			}
			if ds := renovateDatasource(f.Ecosystem); ds != "" {
				rule.MatchDatasources = []string{ds}
			}
			rules = append(rules, rule)
		}
	}

	// 4. Org-Wide EOL Runtime Modernization rule
	eolSet := map[string]bool{}
	eolNotes := []string{}
	for _, p := range legacyProcs {
		if p.EOLStatus != "eol" || !teamAllowed(p.Team) {
			continue
		}
		k := p.Runtime + " " + p.RuntimeVersion
		if eolSet[k] {
			continue
		}
		eolSet[k] = true
		eolNotes = append(eolNotes, fmt.Sprintf("%s %s (EOL %s) -> upgrade to %s",
			p.Runtime, p.RuntimeVersion, p.EOLDate, firstNonEmpty(p.LatestCycle, "current LTS")))
	}
	if len(eolNotes) > 0 {
		sort.Strings(eolNotes)
		rules = append(rules, RenovatePackageRule{
			Description:      "Karon Org EOL Runtime Modernization — prioritize base images & language toolchains",
			MatchDatasources: []string{"docker", "java-version", "node-version", "python-version", "dotnet-sdk"},
			GroupName:        "karon-org-eol-modernization",
			Labels:           []string{"modernization", "karon-eol"},
			PRPriority:       80,
			PRBodyNotes:      eolNotes,
		})
	}

	// 5. Routine weekly noise reduction
	rules = append(rules, RenovatePackageRule{
		Description: "Batch routine non-security minor/patch updates weekly to minimize PR fatigue",
		GroupName:   "routine-weekly-dependencies",
		Schedule:    []string{"on monday before 7am"},
		PRPriority:  10,
	})

	scopeDesc := "organization-wide fleet"
	if teamFilter != "" {
		scopeDesc = "team " + teamFilter
	}
	cfg := RenovateConfig{
		Schema:              "https://docs.renovatebot.com/renovate-schema.json",
		Description:         fmt.Sprintf("Karon Live Runtime Mend Renovate Preset (%s) — extend via \"extends\": [\"https://<karon-host>/api/v1/renovate-preset.json\"]", scopeDesc),
		Extends:             []string{"config:recommended", ":dependencyDashboard"},
		Labels:              []string{"dependencies", "karon-org-preset"},
		DependencyDashboard: true,
		PRConcurrentLimit:   5,
		VulnerabilityAlerts: map[string]any{
			"enabled": true,
			"labels":  []string{"security", "karon-cve"},
		},
		PackageRules: rules,
	}
	return &cfg, marshalCleanJSON(cfg), nil
}
