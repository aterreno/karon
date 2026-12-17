package server

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ImpactAppRef identifies an application improved by a simulated package upgrade.
type ImpactAppRef struct {
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	Team        string `json:"team"`
}

// RemediationImpactItem represents one high-leverage package upgrade across the estate.
type RemediationImpactItem struct {
	Rank                      int            `json:"rank"`
	PackageName               string         `json:"package_name"`
	Ecosystem                 string         `json:"ecosystem"`
	CurrentVersions           []string       `json:"current_versions"`
	RecommendedVersion        string         `json:"recommended_version"`
	CVEsEliminated            int            `json:"cves_eliminated"`
	KEVEliminated             int            `json:"kev_eliminated"`
	CriticalEliminated        int            `json:"critical_eliminated"`
	HighEliminated            int            `json:"high_eliminated"`
	ConfirmedLoadedEliminated int            `json:"confirmed_loaded_eliminated"`
	AttackPathsBroken         int            `json:"attack_paths_broken"`
	AffectedAppsCount         int            `json:"affected_apps_count"`
	AffectedApps              []ImpactAppRef `json:"affected_apps"`
	CVEIDs                    []string       `json:"cve_ids"`
	UpgradeCommand            string         `json:"upgrade_command"`
	ImpactScore               int            `json:"impact_score"`
}

// RemediationImpactSummary aggregates the combined risk reduction of fixing the Top-N highest-leverage packages.
type RemediationImpactSummary struct {
	TopN                  int    `json:"top_n"`
	TotalOpenCVEs         int    `json:"total_open_cves"`
	TotalKEVs             int    `json:"total_kevs"`
	TotalAttackPaths      int    `json:"total_attack_paths"`
	TopNCVEsEliminated    int    `json:"top_n_cves_eliminated"`
	TopNCVEPct            int    `json:"top_n_cve_pct"`
	TopNKEVsEliminated    int    `json:"top_n_kevs_eliminated"`
	TopNKEVPct            int    `json:"top_n_kev_pct"`
	TopNAttackPathsBroken int    `json:"top_n_attack_paths_broken"`
	Headline              string `json:"headline"`
}

// RemediationImpactResponse powers the "Top-3 Fixes" Blast-Radius Impact Simulator API & UI card.
type RemediationImpactResponse struct {
	GeneratedAt string                   `json:"generated_at"`
	Limit       int                      `json:"limit"`
	Summary     RemediationImpactSummary `json:"summary"`
	TopFixes    []RemediationImpactItem  `json:"top_fixes"`
}

// SimulateRemediationImpact ranks package upgrades by combined blast-radius risk reduction
// (CISA KEVs eliminated + Critical/High/Confirmed-Loaded CVEs eliminated + Live Attack Paths broken),
// strictly scoped to the caller's RBAC AccessContext.
func (s *Store) SimulateRemediationImpact(ctx context.Context, acc AccessContext, limit int) (*RemediationImpactResponse, error) {
	if limit <= 0 {
		limit = 5
	}
	if limit > 25 {
		limit = 25
	}

	allVulns, err := s.ListVulnerabilities(ctx, "", "", "")
	if err != nil {
		return nil, err
	}
	vulns := FilterVulnerabilitiesForAccess(allVulns, acc)

	// Map accessible attack paths by app ID
	appAttackPaths := map[string][]string{}
	totalAttackPaths := 0
	if topo, terr := s.GetServiceTopology(ctx); terr == nil && topo != nil {
		nodeTeam := map[string]string{}
		for _, n := range topo.Nodes {
			if n.Kind == "app" {
				nodeTeam[n.ID] = n.Team
			}
		}
		for _, ap := range topo.AttackPaths {
			if acc.IsTeamScoped() {
				if team, ok := nodeTeam[ap.EntryAppID]; ok && !acc.CanAccessTeam(team) {
					continue
				}
			}
			totalAttackPaths++
			seenApp := map[string]bool{}
			if ap.EntryAppID != "" {
				appAttackPaths[ap.EntryAppID] = append(appAttackPaths[ap.EntryAppID], ap.ID)
				seenApp[ap.EntryAppID] = true
			}
			for _, nid := range ap.NodeIDs {
				if !seenApp[nid] {
					if _, isApp := nodeTeam[nid]; isApp {
						appAttackPaths[nid] = append(appAttackPaths[nid], ap.ID)
						seenApp[nid] = true
					}
				}
			}
		}
	}

	type pkgBucket struct {
		name           string
		ecosystem      string
		versions       map[string]bool
		fixedVersions  []string
		cves           map[string]bool
		kevs           map[string]bool
		crits          map[string]bool
		highs          map[string]bool
		loadedCVEs     map[string]bool
		attackPaths    map[string]bool
		apps           map[string]ImpactAppRef
	}

	buckets := map[string]*pkgBucket{}
	openCVESet := map[string]bool{}
	openKEVSet := map[string]bool{}

	for _, v := range vulns {
		if v.IsSuppressed {
			continue
		}
		openCVESet[v.ID] = true
		if v.IsKEV {
			openKEVSet[v.ID] = true
		}
		sev := strings.ToUpper(strings.TrimSpace(v.Severity))

		for _, br := range v.BlastRadius {
			if br.VEXStatus == "not_affected" || br.VEXStatus == "fixed_pending_deploy" {
				continue
			}
			pkgName := strings.TrimSpace(br.PackageName)
			if pkgName == "" {
				continue
			}
			eco := strings.TrimSpace(br.Ecosystem)
			key := strings.ToLower(eco) + "|" + strings.ToLower(pkgName)
			b, ok := buckets[key]
			if !ok {
				b = &pkgBucket{
					name:        pkgName,
					ecosystem:   eco,
					versions:    map[string]bool{},
					cves:        map[string]bool{},
					kevs:        map[string]bool{},
					crits:       map[string]bool{},
					highs:       map[string]bool{},
					loadedCVEs:  map[string]bool{},
					attackPaths: map[string]bool{},
					apps:        map[string]ImpactAppRef{},
				}
				buckets[key] = b
			}
			if br.InstalledVersion != "" {
				b.versions[br.InstalledVersion] = true
			}
			if fv := strings.TrimSpace(br.FixedVersion); fv != "" {
				b.fixedVersions = append(b.fixedVersions, fv)
			}
			b.cves[v.ID] = true
			if v.IsKEV {
				b.kevs[v.ID] = true
			}
			if sev == "CRITICAL" {
				b.crits[v.ID] = true
			} else if sev == "HIGH" {
				b.highs[v.ID] = true
			}
			if br.LoadedInMemory || v.ConfirmedLoaded {
				b.loadedCVEs[v.ID] = true
			}
			b.apps[br.AppID] = ImpactAppRef{
				AppID:       br.AppID,
				AppName:     br.AppName,
				Environment: br.Environment,
				Team:        br.Team,
			}
			// Fixing a KEV or Critical vulnerability on an attack-path node breaks that attack path
			if v.IsKEV || sev == "CRITICAL" {
				for _, apID := range appAttackPaths[br.AppID] {
					b.attackPaths[apID] = true
				}
			}
		}
	}

	type scoredBucket struct {
		bucket *pkgBucket
		item   RemediationImpactItem
	}
	var ranked []scoredBucket
	for _, b := range buckets {
		vers := make([]string, 0, len(b.versions))
		for v := range b.versions {
			vers = append(vers, v)
		}
		sort.Strings(vers)

		cveIDs := make([]string, 0, len(b.cves))
		for cid := range b.cves {
			cveIDs = append(cveIDs, cid)
		}
		sort.Strings(cveIDs)

		apps := make([]ImpactAppRef, 0, len(b.apps))
		for _, ar := range b.apps {
			apps = append(apps, ar)
		}
		sort.Slice(apps, func(i, j int) bool { return apps[i].AppName < apps[j].AppName })

		recVer := pickRecommendedFixVersion(b.fixedVersions)
		score := len(b.kevs)*100 +
			len(b.attackPaths)*40 +
			len(b.crits)*30 +
			len(b.loadedCVEs)*25 +
			len(b.highs)*10 +
			len(b.cves)*3 +
			len(b.apps)*5

		ranked = append(ranked, scoredBucket{
			bucket: b,
			item: RemediationImpactItem{
				PackageName:               b.name,
				Ecosystem:                 b.ecosystem,
				CurrentVersions:           vers,
				RecommendedVersion:        recVer,
				CVEsEliminated:            len(b.cves),
				KEVEliminated:             len(b.kevs),
				CriticalEliminated:        len(b.crits),
				HighEliminated:            len(b.highs),
				ConfirmedLoadedEliminated: len(b.loadedCVEs),
				AttackPathsBroken:         len(b.attackPaths),
				AffectedAppsCount:         len(apps),
				AffectedApps:              apps,
				CVEIDs:                    cveIDs,
				UpgradeCommand:            formatUpgradeCommand(b.ecosystem, b.name, recVer),
				ImpactScore:               score,
			},
		})
	}

	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].item.ImpactScore != ranked[j].item.ImpactScore {
			return ranked[i].item.ImpactScore > ranked[j].item.ImpactScore
		}
		if ranked[i].item.KEVEliminated != ranked[j].item.KEVEliminated {
			return ranked[i].item.KEVEliminated > ranked[j].item.KEVEliminated
		}
		if ranked[i].item.CVEsEliminated != ranked[j].item.CVEsEliminated {
			return ranked[i].item.CVEsEliminated > ranked[j].item.CVEsEliminated
		}
		return ranked[i].item.PackageName < ranked[j].item.PackageName
	})

	// Compute cumulative non-double-counted impact for the Top 3 packages
	topN := 3
	if len(ranked) < topN {
		topN = len(ranked)
	}
	unionCVEs := map[string]bool{}
	unionKEVs := map[string]bool{}
	unionPaths := map[string]bool{}
	for i := 0; i < topN; i++ {
		for cid := range ranked[i].bucket.cves {
			unionCVEs[cid] = true
		}
		for kid := range ranked[i].bucket.kevs {
			unionKEVs[kid] = true
		}
		for pid := range ranked[i].bucket.attackPaths {
			unionPaths[pid] = true
		}
	}

	outItems := make([]RemediationImpactItem, 0, minInt(limit, len(ranked)))
	for i := 0; i < len(ranked) && i < limit; i++ {
		it := ranked[i].item
		it.Rank = i + 1
		outItems = append(outItems, it)
	}

	cvePct := pctInt(len(unionCVEs), len(openCVESet))
	kevPct := pctInt(len(unionKEVs), len(openKEVSet))

	headline := "No open vulnerable packages require immediate upgrades."
	if topN > 0 {
		parts := []string{}
		if len(openKEVSet) > 0 {
			parts = append(parts, fmt.Sprintf("%d%% of CISA KEVs (%d/%d)", kevPct, len(unionKEVs), len(openKEVSet)))
		}
		if len(openCVESet) > 0 {
			parts = append(parts, fmt.Sprintf("%d%% of open CVEs (%d/%d)", cvePct, len(unionCVEs), len(openCVESet)))
		}
		if totalAttackPaths > 0 && len(unionPaths) > 0 {
			parts = append(parts, fmt.Sprintf("breaks %d/%d live Attack Paths", len(unionPaths), totalAttackPaths))
		}
		headline = fmt.Sprintf("Fixing the top %d package%s eliminates %s.", topN, pluralS(topN), strings.Join(parts, ", "))
	}

	return &RemediationImpactResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Limit:       limit,
		Summary: RemediationImpactSummary{
			TopN:                  topN,
			TotalOpenCVEs:         len(openCVESet),
			TotalKEVs:             len(openKEVSet),
			TotalAttackPaths:      totalAttackPaths,
			TopNCVEsEliminated:    len(unionCVEs),
			TopNCVEPct:            cvePct,
			TopNKEVsEliminated:    len(unionKEVs),
			TopNKEVPct:            kevPct,
			TopNAttackPathsBroken: len(unionPaths),
			Headline:              headline,
		},
		TopFixes: outItems,
	}, nil
}

func pickRecommendedFixVersion(candidates []string) string {
	if len(candidates) == 0 {
		return ""
	}
	best := candidates[0]
	for _, c := range candidates[1:] {
		if compareSemverStrings(c, best) > 0 {
			best = c
		}
	}
	return best
}

func compareSemverStrings(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var sa, sb string
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		var na, nb int
		_, ea := fmt.Sscanf(sa, "%d", &na)
		_, eb := fmt.Sscanf(sb, "%d", &nb)
		if ea == nil && eb == nil && na != nb {
			if na > nb {
				return 1
			}
			return -1
		}
		if sa != sb {
			if sa > sb {
				return 1
			}
			return -1
		}
	}
	return 0
}

func formatUpgradeCommand(ecosystem, pkg, targetVer string) string {
	ver := targetVer
	if ver == "" {
		ver = "latest"
	}
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "npm", "javascript", "node":
		return fmt.Sprintf("npm install %s@%s", pkg, ver)
	case "pypi", "python":
		if targetVer != "" {
			return fmt.Sprintf("pip install \"%s>=%s\"", pkg, ver)
		}
		return fmt.Sprintf("pip install --upgrade %s", pkg)
	case "go", "golang":
		if targetVer != "" && !strings.HasPrefix(ver, "v") {
			ver = "v" + ver
		}
		return fmt.Sprintf("go get %s@%s && go mod tidy", pkg, ver)
	case "cargo", "rust":
		if targetVer != "" {
			return fmt.Sprintf("cargo update -p %s --precise %s", pkg, ver)
		}
		return fmt.Sprintf("cargo update -p %s", pkg)
	case "maven", "java":
		return fmt.Sprintf("Bump %s to %s in pom.xml / build.gradle", pkg, ver)
	case "rubygems", "ruby":
		return fmt.Sprintf("bundle update %s", pkg)
	case "composer", "php":
		return fmt.Sprintf("composer require %s:^%s", pkg, ver)
	case "nuget", "dotnet":
		if targetVer != "" {
			return fmt.Sprintf("dotnet add package %s --version %s", pkg, ver)
		}
		return fmt.Sprintf("dotnet add package %s", pkg)
	default:
		return fmt.Sprintf("Upgrade %s -> %s", pkg, ver)
	}
}

func pctInt(num, den int) int {
	if den <= 0 || num <= 0 {
		return 0
	}
	return int(math.Round(float64(num) * 100.0 / float64(den)))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
