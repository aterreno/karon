package server

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// GlobalSearchHit represents one typed match across Karon's entire production estate.
type GlobalSearchHit struct {
	Category string `json:"category"` // vulnerability, library, application, runtime, certificate, host
	ID       string `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
	Badge    string `json:"badge,omitempty"`
	Severity string `json:"severity,omitempty"`
	AppID    string `json:"app_id,omitempty"`
	AppName  string `json:"app_name,omitempty"`
	Team     string `json:"team,omitempty"`
	Exposure string `json:"exposure,omitempty"`
}

// GlobalSearchResponse powers the Cmd+K Zero-Day Command Palette & Emergency Incident Brief generator.
type GlobalSearchResponse struct {
	Query                 string            `json:"query"`
	TotalHits             int               `json:"total_hits"`
	AffectedAppsCount     int               `json:"affected_apps_count"`
	ExposedAppsCount      int               `json:"exposed_apps_count"`
	Hits                  []GlobalSearchHit `json:"hits"`
	IncidentBriefMarkdown string            `json:"incident_brief_markdown"`
}

// GlobalSearch performs fast cross-entity zero-day search across CVEs, SBOM libraries, licenses,
// applications, runtimes/Git repos, hosts, and TLS certificates, plus synthesizes a ready-to-paste Incident Brief.
func (s *Store) GlobalSearch(ctx context.Context, rawQuery string) (*GlobalSearchResponse, error) {
	q := strings.TrimSpace(rawQuery)
	resp := &GlobalSearchResponse{
		Query: q,
		Hits:  []GlobalSearchHit{},
	}
	if q == "" {
		return resp, nil
	}
	lowQ := strings.ToLower(q)

	affectedApps := map[string]struct {
		name     string
		team     string
		exposure string
		detail   string
	}{}
	recordAffected := func(appID, appName, team, exposure, detail string) {
		if appID == "" {
			return
		}
		prev, exists := affectedApps[appID]
		if !exists {
			affectedApps[appID] = struct {
				name     string
				team     string
				exposure string
				detail   string
			}{name: appName, team: team, exposure: exposure, detail: detail}
			return
		}
		if prev.exposure != "internet" && (exposure == "internet" || exposure == "internet-exposed") {
			prev.exposure = "internet"
		}
		affectedApps[appID] = prev
	}

	// 1. Vulnerabilities (CVE ID, GHSA alias, summary, affected package)
	if vulns, err := s.ListVulnerabilities(ctx, "", q, ""); err == nil {
		for i, v := range vulns {
			if i >= 10 {
				break
			}
			badge := v.Severity
			if v.IsKEV {
				badge = "CISA KEV"
			}
			resp.Hits = append(resp.Hits, GlobalSearchHit{
				Category: "vulnerability",
				ID:       v.ID,
				Title:    v.ID,
				Subtitle: fmt.Sprintf("%s · %d app(s) affected", v.Summary, v.AffectedApps),
				Badge:    badge,
				Severity: v.Severity,
				Exposure: v.Reachability,
			})
			for _, br := range v.BlastRadius {
				fix := br.FixedVersion
				if fix == "" {
					fix = "latest patched"
				}
				recordAffected(br.AppID, br.AppName, br.Team, br.Exposure,
					fmt.Sprintf("%s (`%s@%s` → `%s`, `%s`)", v.ID, br.PackageName, br.InstalledVersion, fix, br.SourceDir))
			}
		}
	}

	// 2. SBOM Libraries & Licenses
	if comps, err := s.ListComponentsPaged(ctx, q, "", "", 15, 0); err == nil {
		for _, c := range comps {
			badge := c.Ecosystem
			if c.License != "" {
				badge = fmt.Sprintf("%s · %s", c.Ecosystem, c.License)
			}
			resp.Hits = append(resp.Hits, GlobalSearchHit{
				Category: "library",
				ID:       fmt.Sprintf("comp-%d", c.ID),
				Title:    fmt.Sprintf("%s@%s", c.Name, c.Version),
				Subtitle: fmt.Sprintf("%s (%s) · %s", c.AppName, c.Hostname, c.SourceDir),
				Badge:    badge,
				Severity: c.MaxSeverity,
				AppID:    c.AppID,
				AppName:  c.AppName,
			})
			recordAffected(c.AppID, c.AppName, "", "", fmt.Sprintf("Library `%s@%s` in `%s`", c.Name, c.Version, c.SourceDir))
		}
	}

	// 3. Applications
	if apps, err := s.ListApps(ctx, "", "", q); err == nil {
		for i, a := range apps {
			if i >= 10 {
				break
			}
			resp.Hits = append(resp.Hits, GlobalSearchHit{
				Category: "application",
				ID:       a.ID,
				Title:    a.Name,
				Subtitle: fmt.Sprintf("%s · team %s · %s", a.Environment, firstNonEmpty(a.Team, "unassigned"), strings.Join(a.Runtimes, ", ")),
				Badge:    a.Criticality,
				AppID:    a.ID,
				AppName:  a.Name,
				Team:     a.Team,
			})
			recordAffected(a.ID, a.Name, a.Team, "", fmt.Sprintf("Runtimes: %s", strings.Join(a.Runtimes, ", ")))
		}
	}

	// 4. Live Runtimes, Frameworks, Served Folders & Git Repos
	if procs, err := s.queryProcesses(ctx, ""); err == nil {
		count := 0
		for _, p := range procs {
			haystack := strings.ToLower(strings.Join([]string{
				p.Runtime, p.RuntimeVersion, p.Framework, p.ServedDir, p.Hostname, p.OSName, p.GitRepo, p.GitCommit, p.ImageRef,
			}, " "))
			if !strings.Contains(haystack, lowQ) {
				continue
			}
			if count < 12 {
				sub := fmt.Sprintf("%s on %s · %s", p.AppName, p.Hostname, p.ServedDir)
				if p.GitRepo != "" {
					sub += " · " + p.GitRepo
				}
				resp.Hits = append(resp.Hits, GlobalSearchHit{
					Category: "runtime",
					ID:       fmt.Sprintf("proc-%d", p.ID),
					Title:    strings.TrimSpace(p.Runtime + " " + p.RuntimeVersion),
					Subtitle: sub,
					Badge:    firstNonEmpty(p.Framework, p.Platform),
					Severity: strings.ToUpper(p.EOLStatus),
					AppID:    p.AppID,
					AppName:  p.AppName,
					Team:     p.Team,
					Exposure: p.Exposure,
				})
				count++
			}
			recordAffected(p.AppID, p.AppName, p.Team, p.Exposure,
				fmt.Sprintf("`%s %s` on `%s` (`%s`)", p.Runtime, p.RuntimeVersion, p.Hostname, p.ServedDir))
		}
	}

	// 5. TLS Certificates
	if certs, err := s.ListTLSCerts(ctx, ""); err == nil {
		count := 0
		for _, c := range certs {
			if !strings.Contains(strings.ToLower(c.SubjectCN+" "+c.Issuer+" "+c.Hostname+" "+c.Status), lowQ) {
				continue
			}
			if count < 8 {
				resp.Hits = append(resp.Hits, GlobalSearchHit{
					Category: "certificate",
					ID:       fmt.Sprintf("cert-%d", c.ID),
					Title:    c.SubjectCN,
					Subtitle: fmt.Sprintf("%s (%s:%d) · expires %s", c.AppName, c.Hostname, c.Port, c.NotAfter[:minInt(10, len(c.NotAfter))]),
					Badge:    c.Status,
					AppID:    c.AppID,
					AppName:  c.AppName,
				})
				count++
			}
			recordAffected(c.AppID, c.AppName, "", "", fmt.Sprintf("TLS cert `%s` (%s)", c.SubjectCN, c.Status))
		}
	}

	resp.TotalHits = len(resp.Hits)
	resp.AffectedAppsCount = len(affectedApps)

	// Synthesize Zero-Day Emergency Incident Brief (ready to paste into Slack / Teams / Incident Channel)
	var sb strings.Builder
	fmt.Fprintf(&sb, "## Karon Zero-Day Blast Radius Brief: `%s`\n", q)
	fmt.Fprintf(&sb, "- **Generated**: `%s`\n", time.Now().UTC().Format(time.RFC3339))

	exposed := 0
	for _, a := range affectedApps {
		if a.exposure == "internet" || a.exposure == "network" || a.exposure == "internet-exposed" {
			exposed++
		}
	}
	resp.ExposedAppsCount = exposed
	fmt.Fprintf(&sb, "- **Blast Radius**: **%d application(s)** affected (**%d network/internet-exposed**), **%d matching records**\n\n",
		resp.AffectedAppsCount, resp.ExposedAppsCount, resp.TotalHits)

	if len(affectedApps) > 0 {
		sb.WriteString("### Affected Production Workloads & Owning Teams\n")
		for _, a := range affectedApps {
			expTag := ""
			if a.exposure == "internet" || a.exposure == "internet-exposed" {
				expTag = " **[INTERNET-EXPOSED]**"
			} else if a.exposure == "network" {
				expTag = " **[NETWORK-EXPOSED]**"
			}
			fmt.Fprintf(&sb, "- **%s** (team: `%s`)%s — %s\n", a.name, firstNonEmpty(a.team, "unassigned"), expTag, a.detail)
		}
	} else {
		sb.WriteString("No active production workloads matched this query.\n")
	}
	resp.IncidentBriefMarkdown = sb.String()

	return resp, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
