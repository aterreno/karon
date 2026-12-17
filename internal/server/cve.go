package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// CVEEnricher joins collected SBOM components against open CVE databases (OSV.dev & optional Grype).
type CVEEnricher struct {
	store            *Store
	httpClient       *http.Client
	osvBaseURL       string
	notifier         *AlertNotifier
	grypeAvailable   bool
	grypeEnabled     bool
	grypeWarming     atomic.Bool
	mu               sync.Mutex
	grypeMu          sync.Mutex
	syncing          bool
	resyncPending    bool
	lastSyncAt       time.Time
	lastSyncCount    int
	lastSyncedDigest string
}

func NewCVEEnricher(store *Store) *CVEEnricher {
	_, grypeErr := exec.LookPath("grype")
	return &CVEEnricher{
		store:          store,
		httpClient:     &http.Client{Timeout: 25 * time.Second},
		osvBaseURL:     "https://api.osv.dev",
		grypeAvailable: grypeErr == nil,
		grypeEnabled:   true,
	}
}

// SetNotifier attaches an AlertNotifier to dispatch webhooks when new CRITICAL or CISA KEV CVEs appear.
func (e *CVEEnricher) SetNotifier(n *AlertNotifier) {
	e.mu.Lock()
	e.notifier = n
	e.mu.Unlock()
}

// SetGrypeEnabled toggles whether Anchore Grype is used when installed on the server.
func (e *CVEEnricher) SetGrypeEnabled(enabled bool) {
	e.mu.Lock()
	e.grypeEnabled = enabled
	e.mu.Unlock()
}

type SyncStatus struct {
	Syncing        bool   `json:"syncing"`
	GrypeAvailable bool   `json:"grype_available"`
	OSVEnabled     bool   `json:"osv_enabled"`
	LastSyncAt     string `json:"last_sync_at,omitempty"`
	LastMatchCount int    `json:"last_match_count"`
}

func (e *CVEEnricher) Status() SyncStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := SyncStatus{
		Syncing:        e.syncing,
		GrypeAvailable: e.grypeAvailable && e.grypeEnabled,
		OSVEnabled:     true,
		LastMatchCount: e.lastSyncCount,
	}
	if !e.lastSyncAt.IsZero() {
		st.LastSyncAt = e.lastSyncAt.UTC().Format(time.RFC3339)
	}
	return st
}

// WarmupGrypeDB asynchronously downloads/updates the Grype vulnerability DB once on startup
// so subsequent SBOM scans execute cleanly in milliseconds without blocking OSV.dev enrichment.
func (e *CVEEnricher) WarmupGrypeDB(ctx context.Context) {
	e.mu.Lock()
	enabled := e.grypeAvailable && e.grypeEnabled
	e.mu.Unlock()
	if !enabled {
		return
	}
	e.grypeWarming.Store(true)
	go func() {
		defer func() {
			e.grypeWarming.Store(false)
			// Immediately schedule a follow-up CVE sync so Grype enriches all components ingested during warmup.
			e.triggerAsyncSync(true, true)
		}()
		e.grypeMu.Lock()
		defer e.grypeMu.Unlock()
		log.Printf("[cve-enricher] warming up Anchore Grype vulnerability DB...")
		cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if out, err := exec.CommandContext(cmdCtx, "grype", "db", "update", "-q").CombinedOutput(); err != nil {
			log.Printf("[cve-enricher] Grype DB warmup warning: %v (%s)", err, truncateStr(strings.TrimSpace(string(out)), 200))
		} else {
			log.Printf("[cve-enricher] Anchore Grype DB ready")
		}
	}()
}

// TriggerAsyncSync starts a debounced background CVE sync. If a sync is already in progress,
// marks resyncPending so newly-arrived hosts are coalesced into one immediate follow-up pass.
func (e *CVEEnricher) TriggerAsyncSync() {
	e.triggerAsyncSync(false, false)
}

func (e *CVEEnricher) triggerAsyncSync(bypassDebounce, forceScan bool) {
	e.mu.Lock()
	if e.syncing {
		e.resyncPending = true
		e.mu.Unlock()
		return
	}
	if !bypassDebounce && !e.lastSyncAt.IsZero() && time.Since(e.lastSyncAt) < 30*time.Second {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		if n, err := e.syncAll(ctx, forceScan); err != nil {
			log.Printf("[karon-server] background CVE sync note: %v", err)
		} else if n > 0 {
			log.Printf("[karon-server] background CVE sync enriched %d vulnerability links", n)
		}
	}()
}

// SyncAll queries OSV.dev and Anchore Grype (when installed & enabled) for every distinct component PURL stored in Karon,
// refreshes the CISA KEV catalog, and dispatches optional webhook alerts for new CRITICAL / KEV findings.
func (e *CVEEnricher) SyncAll(ctx context.Context) (int, error) {
	return e.syncAll(ctx, true)
}

func (e *CVEEnricher) syncAll(ctx context.Context, force bool) (int, error) {
	e.mu.Lock()
	if e.syncing {
		e.resyncPending = true
		e.mu.Unlock()
		return 0, nil
	}
	e.syncing = true
	e.resyncPending = false
	useGrype := e.grypeAvailable && e.grypeEnabled
	runGrype := useGrype && !e.grypeWarming.Load()
	prevDigest := e.lastSyncedDigest
	prevSyncAt := e.lastSyncAt
	notifier := e.notifier
	e.mu.Unlock()

	ranFullSync := false
	currentDigest := ""
	defer func() {
		e.mu.Lock()
		e.syncing = false
		if ranFullSync {
			e.lastSyncAt = time.Now().UTC()
			if currentDigest != "" {
				e.lastSyncedDigest = currentDigest
			}
		}
		shouldResync := e.resyncPending
		e.resyncPending = false
		e.mu.Unlock()
		if shouldResync {
			go func() {
				time.Sleep(2 * time.Second)
				e.triggerAsyncSync(true, false)
			}()
		}
	}()

	comps, err := e.store.ListUniqueQueryableComponents(ctx)
	if err != nil {
		return 0, err
	}
	if len(comps) == 0 {
		return 0, nil
	}

	// Deduplicate steady-state background syncs when distinct PURLs + Grype readiness are unchanged (<10m).
	currentDigest = computeComponentSyncDigest(comps, runGrype)
	if !force && prevDigest != "" && currentDigest == prevDigest && !prevSyncAt.IsZero() && time.Since(prevSyncAt) < 10*time.Minute {
		return 0, nil
	}
	ranFullSync = true

	// 0. Refresh CISA Known Exploited Vulnerabilities (KEV) catalog (12h cached, gracefully offline-safe)
	if kev := e.store.KEV(); kev != nil {
		kevCtx, kevCancel := context.WithTimeout(ctx, 15*time.Second)
		if _, err := kev.Refresh(kevCtx, e.httpClient); err == nil {
			_ = e.store.RefreshKEVFlags(ctx)
		}
		kevCancel()
	}

	totalMatched := 0
	var warnings []string

	// 1. OSV.dev Batch API first (fast, ~1-2s, never blocked by Grype DB hydration)
	osvCtx, osvCancel := context.WithTimeout(ctx, 2*time.Minute)
	osvMatched, osvErr := e.syncWithOSV(osvCtx, comps)
	osvCancel()
	totalMatched += osvMatched
	if osvErr != nil {
		log.Printf("[cve-enricher] OSV.dev sync warning: %v", osvErr)
		warnings = append(warnings, osvErr.Error())
	}

	// 2. Anchore Grype (serialized via grypeMu; skipped while cold DB warmup is downloading so OSV.dev/KEV/EPSS publish immediately)
	if runGrype {
		bom := buildConsolidatedBOM(comps)
		gCount, gErr := e.EnrichSBOMWithGrype(ctx, bom)
		totalMatched += gCount
		if gErr != nil {
			log.Printf("[cve-enricher] Grype sync warning: %v", gErr)
			warnings = append(warnings, "grype: "+gErr.Error())
		}
	}

	// 2b. Refresh FIRST.org EPSS 30-day exploitation probability scores (best-effort, offline-safe)
	if epss := e.store.EPSS(); epss != nil {
		if cveIDs, err := e.store.ListAllCVEIDs(ctx); err == nil && len(cveIDs) > 0 {
			epssCtx, epssCancel := context.WithTimeout(ctx, 15*time.Second)
			if scores, err := epss.FetchBatch(epssCtx, e.httpClient, cveIDs); err == nil && len(scores) > 0 {
				_ = e.store.UpdateEPSSScores(ctx, scores)
			}
			epssCancel()
		}
	}

	e.mu.Lock()
	e.lastSyncCount = totalMatched
	e.mu.Unlock()

	// 3. Fire deduplicated webhook alerts for newly discovered CRITICAL or CISA KEV vulnerabilities
	if notifier != nil {
		if vulns, vErr := e.store.ListVulnerabilities(ctx, "", "", ""); vErr == nil {
			alertCtx, alertCancel := context.WithTimeout(ctx, 15*time.Second)
			if sent, aErr := notifier.NotifyNewCriticalOrKEV(alertCtx, vulns); aErr != nil {
				log.Printf("[cve-enricher] alert webhook warning: %v", aErr)
			} else if sent > 0 {
				log.Printf("[cve-enricher] dispatched webhook alert for %d new CRITICAL/KEV findings", sent)
			}
			alertCancel()
		}
	}

	if len(warnings) > 0 && totalMatched == 0 {
		return totalMatched, fmt.Errorf("%s", strings.Join(warnings, "; "))
	}
	return totalMatched, nil
}

func computeComponentSyncDigest(comps []DistinctQueryComponent, runGrype bool) string {
	purls := make([]string, 0, len(comps))
	for _, c := range comps {
		purls = append(purls, c.PURL+"|"+c.Name+"@"+c.Version)
	}
	sort.Strings(purls)
	h := sha256.New()
	if runGrype {
		h.Write([]byte("grype:1\n"))
	} else {
		h.Write([]byte("grype:0\n"))
	}
	for _, p := range purls {
		h.Write([]byte(p))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func buildConsolidatedBOM(comps []DistinctQueryComponent) model.CycloneDXBOM {
	bom := model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
	}
	for _, c := range comps {
		compType := c.Type
		if compType == "" {
			compType = "library"
		}
		bom.Components = append(bom.Components, model.CycloneDXComponent{
			BOMRef:  c.PURL,
			Type:    compType,
			Name:    c.Name,
			Version: c.Version,
			PURL:    c.PURL,
		})
	}
	return bom
}

// EnrichSBOMWithGrype runs Anchore Grype against a CycloneDX SBOM if grype is installed and enabled on the server.
func (e *CVEEnricher) EnrichSBOMWithGrype(ctx context.Context, bom model.CycloneDXBOM) (int, error) {
	e.mu.Lock()
	enabled := e.grypeAvailable && e.grypeEnabled
	e.mu.Unlock()
	if !enabled || len(bom.Components) == 0 {
		return 0, nil
	}

	e.grypeMu.Lock()
	defer e.grypeMu.Unlock()

	raw, err := json.Marshal(bom)
	if err != nil {
		return 0, err
	}
	tmpFile, err := os.CreateTemp("", "karon-sbom-*.cdx.json")
	if err != nil {
		return 0, fmt.Errorf("create temp sbom for grype: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpFile.Write(raw); err != nil {
		tmpFile.Close()
		return 0, fmt.Errorf("write temp sbom for grype: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return 0, fmt.Errorf("close temp sbom for grype: %w", err)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	var stderrBuf bytes.Buffer
	cmd := exec.CommandContext(cmdCtx, "grype", "sbom:"+tmpPath, "-o", "json", "-q")
	cmd.Stderr = &stderrBuf
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" {
			return 0, fmt.Errorf("%w: %s", err, msg)
		}
		return 0, err
	}
	if len(out) == 0 {
		return 0, nil
	}

	records, err := parseGrypeJSON(out)
	if err != nil {
		return 0, err
	}

	count := 0
	for _, rec := range records {
		if err := e.store.UpsertVulnerability(ctx, rec); err == nil {
			count++
		}
	}
	return count, nil
}

func parseGrypeJSON(out []byte) ([]model.VulnerabilityRecord, error) {
	var parsed struct {
		Matches []struct {
			Vulnerability struct {
				ID          string   `json:"id"`
				Severity    string   `json:"severity"`
				Description string   `json:"description"`
				URLs        []string `json:"urls"`
				Fix         struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
				CVSS []struct {
					Metrics struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"metrics"`
				} `json:"cvss"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				PURL    string `json:"purl"`
				Type    string `json:"type"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, err
	}

	var records []model.VulnerabilityRecord
	for _, m := range parsed.Matches {
		if m.Artifact.PURL == "" || m.Vulnerability.ID == "" {
			continue
		}
		var score float64
		for _, cv := range m.Vulnerability.CVSS {
			if cv.Metrics.BaseScore > score {
				score = cv.Metrics.BaseScore
			}
		}
		fixed := ""
		if len(m.Vulnerability.Fix.Versions) > 0 {
			fixed = m.Vulnerability.Fix.Versions[0]
		}
		records = append(records, model.VulnerabilityRecord{
			ID:               m.Vulnerability.ID,
			Severity:         normalizeSeverity(m.Vulnerability.Severity, score),
			CVSSScore:        score,
			Summary:          truncateStr(m.Vulnerability.Description, 240),
			Details:          m.Vulnerability.Description,
			FixedVersion:     fixed,
			Ecosystem:        m.Artifact.Type,
			PackageName:      m.Artifact.Name,
			InstalledVersion: m.Artifact.Version,
			PURL:             m.Artifact.PURL,
			Source:           "grype",
			References:       m.Vulnerability.URLs,
		})
	}
	return records, nil
}

// --- OSV.dev Batch API Client ---

type osvBatchReq struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package *osvPackage `json:"package,omitempty"`
	Version string      `json:"version,omitempty"`
}

type osvPackage struct {
	PURL      string `json:"purl,omitempty"`
	Name      string `json:"name,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
}

type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvVulnDetail struct {
	ID         string   `json:"id"`
	Aliases    []string `json:"aliases"`
	Summary    string   `json:"summary"`
	Details    string   `json:"details"`
	Published  string   `json:"published"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (e *CVEEnricher) syncWithOSV(ctx context.Context, comps []DistinctQueryComponent) (int, error) {
	// Filter PURLs that OSV.dev supports well (skip empty, generic, unknown) and prioritize
	// fast application-ecosystem PURLs ahead of large OS distro package lists so a slow OS batch
	// never prevents application CVEs (npm/PyPI/Maven/Go/NuGet) from enriching immediately.
	var appComps, osComps []DistinctQueryComponent
	for _, c := range comps {
		p := strings.TrimSpace(c.PURL)
		if p == "" || strings.HasPrefix(p, "pkg:generic/") || strings.Contains(p, "/unknown/") {
			continue
		}
		if strings.HasPrefix(p, "pkg:deb/") || strings.HasPrefix(p, "pkg:rpm/") || strings.HasPrefix(p, "pkg:apk/") {
			osComps = append(osComps, c)
		} else {
			appComps = append(appComps, c)
		}
	}
	queryComps := append(appComps, osComps...)
	if len(queryComps) == 0 {
		return 0, nil
	}

	type vulnMatch struct {
		comp   DistinctQueryComponent
		vulnID string
	}
	var matches []vulnMatch
	uniqueVulnIDs := map[string]bool{}
	var batchErr error

	// Batch in chunks of 100 (smaller chunks avoid OSV.dev server-side timeouts on distro PURLs).
	const batchSize = 100
	for start := 0; start < len(queryComps); start += batchSize {
		end := start + batchSize
		if end > len(queryComps) {
			end = len(queryComps)
		}
		chunk := queryComps[start:end]

		reqPayload := osvBatchReq{Queries: make([]osvQuery, len(chunk))}
		for i, c := range chunk {
			reqPayload.Queries[i] = osvQuery{
				Package: &osvPackage{PURL: c.PURL},
			}
		}

		bodyBytes, _ := json.Marshal(reqPayload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.osvBaseURL+"/v1/querybatch", bytes.NewReader(bodyBytes))
		if err != nil {
			batchErr = err
			break
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := e.httpClient.Do(req)
		if err != nil {
			batchErr = fmt.Errorf("osv querybatch (batch %d/%d): %w", start/batchSize+1, (len(queryComps)+batchSize-1)/batchSize, err)
			// Preserve matches already found in earlier batches (especially app ecosystems) instead of discarding them.
			if len(matches) > 0 {
				log.Printf("[cve-enricher] %v (keeping %d matches from prior batches)", batchErr, len(matches))
				break
			}
			return 0, batchErr
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			batchErr = fmt.Errorf("osv querybatch status %d", resp.StatusCode)
			if len(matches) > 0 {
				log.Printf("[cve-enricher] %v (keeping %d matches from prior batches)", batchErr, len(matches))
				break
			}
			return 0, batchErr
		}

		var batchResp osvBatchResp
		if err := json.Unmarshal(respBytes, &batchResp); err != nil {
			batchErr = err
			if len(matches) > 0 {
				break
			}
			return 0, err
		}

		for i, r := range batchResp.Results {
			if i >= len(chunk) {
				break
			}
			for _, v := range r.Vulns {
				matches = append(matches, vulnMatch{comp: chunk[i], vulnID: v.ID})
				uniqueVulnIDs[v.ID] = true
			}
		}
	}

	// Reuse recently cached vulnerabilities in SQLite (24h freshness) so repeat syncs avoid redundant HTTP calls.
	freshMap, _ := e.store.ListFreshVulnerabilityIDs(ctx, 24*time.Hour)
	var toFetch []string
	for vid := range uniqueVulnIDs {
		if _, cached := freshMap[vid]; !cached {
			toFetch = append(toFetch, vid)
		}
	}

	// Fetch uncached vulnerability details concurrently via a bounded worker pool (no silent 150-CVE cap).
	detailsCache := map[string]*osvVulnDetail{}
	if len(toFetch) > 0 {
		const maxWorkers = 8
		workers := maxWorkers
		if len(toFetch) < workers {
			workers = len(toFetch)
		}
		jobs := make(chan string, len(toFetch))
		for _, vid := range toFetch {
			jobs <- vid
		}
		close(jobs)

		var (
			cacheMu sync.Mutex
			wg      sync.WaitGroup
		)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for vid := range jobs {
					if ctx.Err() != nil {
						return
					}
					if d, err := e.fetchOSVVuln(ctx, vid); err == nil && d != nil {
						cacheMu.Lock()
						detailsCache[vid] = d
						cacheMu.Unlock()
					}
				}
			}()
		}
		wg.Wait()
	}

	saved := 0
	for _, m := range matches {
		if d, ok := detailsCache[m.vulnID]; ok {
			rec := osvDetailToRecord(d, m.comp)
			if err := e.store.UpsertVulnerability(ctx, rec); err == nil {
				saved++
			}
			continue
		}
		if canonicalID, ok := freshMap[m.vulnID]; ok {
			if err := e.store.LinkComponentVulnerability(ctx, m.comp, canonicalID); err == nil {
				saved++
			}
		}
	}
	return saved, nil
}

func (e *CVEEnricher) fetchOSVVuln(ctx context.Context, id string) (*osvVulnDetail, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.osvBaseURL+"/v1/vulns/"+id, nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv vuln %s status %d", id, resp.StatusCode)
	}
	var detail osvVulnDetail
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&detail); err != nil {
		return nil, err
	}
	return &detail, nil
}

func osvDetailToRecord(d *osvVulnDetail, comp DistinctQueryComponent) model.VulnerabilityRecord {
	primaryID := d.ID
	aliases := append([]string{}, d.Aliases...)
	// Prefer CVE-* as primary display ID if present in aliases
	for _, a := range d.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			primaryID = a
			aliases = append(aliases, d.ID)
			break
		}
	}

	var score float64
	for _, s := range d.Severity {
		if v, err := strconv.ParseFloat(s.Score, 64); err == nil && v > score {
			score = v
		}
	}

	sev := normalizeSeverity(d.DatabaseSpecific.Severity, score)
	if score == 0 {
		switch sev {
		case "CRITICAL":
			score = 9.5
		case "HIGH":
			score = 7.8
		case "MEDIUM":
			score = 5.5
		case "LOW":
			score = 3.1
		}
	}

	fixed := ""
	for _, aff := range d.Affected {
		for _, rng := range aff.Ranges {
			for _, ev := range rng.Events {
				if ev.Fixed != "" {
					fixed = ev.Fixed
					break
				}
			}
			if fixed != "" {
				break
			}
		}
		if fixed != "" {
			break
		}
	}

	var refs []string
	for i, r := range d.References {
		if i >= 5 {
			break
		}
		if r.URL != "" {
			refs = append(refs, r.URL)
		}
	}

	summary := d.Summary
	if summary == "" {
		summary = truncateStr(d.Details, 200)
	}

	return model.VulnerabilityRecord{
		ID:               primaryID,
		Aliases:          dedupeStrings(aliases, primaryID),
		Severity:         sev,
		CVSSScore:        score,
		Summary:          summary,
		Details:          truncateStr(d.Details, 1200),
		FixedVersion:     fixed,
		Ecosystem:        comp.Ecosystem,
		PackageName:      comp.Name,
		InstalledVersion: comp.Version,
		PURL:             comp.PURL,
		Source:           "osv.dev",
		References:       refs,
		PublishedAt:      d.Published,
	}
}

func normalizeSeverity(raw string, score float64) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	}
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "MEDIUM"
	}
}

func dedupeStrings(in []string, exclude string) []string {
	seen := map[string]bool{exclude: true}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
