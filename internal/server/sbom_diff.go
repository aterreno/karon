package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

// SBOMDiffEntry describes a single component addition, removal, or version bump between two sweeps.
type SBOMDiffEntry struct {
	Name       string `json:"name"`
	Ecosystem  string `json:"ecosystem"`
	Type       string `json:"type"`
	Version    string `json:"version,omitempty"`
	OldVersion string `json:"old_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`
	PURL       string `json:"purl,omitempty"`
	SourceDir  string `json:"source_dir,omitempty"`
}

// SBOMDiffResponse compares an application's latest two distinct stored SBOM sweeps.
type SBOMDiffResponse struct {
	AppID           string          `json:"app_id"`
	AppName         string          `json:"app_name"`
	Environment     string          `json:"environment"`
	HasPrevious     bool            `json:"has_previous"`
	FromSnapshotID  int64           `json:"from_snapshot_id,omitempty"`
	FromCollectedAt string          `json:"from_collected_at,omitempty"`
	ToSnapshotID    int64           `json:"to_snapshot_id,omitempty"`
	ToCollectedAt   string          `json:"to_collected_at,omitempty"`
	AddedCount      int             `json:"added_count"`
	RemovedCount    int             `json:"removed_count"`
	UpgradedCount   int             `json:"upgraded_count"`
	UnchangedCount  int             `json:"unchanged_count"`
	Added           []SBOMDiffEntry `json:"added"`
	Removed         []SBOMDiffEntry `json:"removed"`
	Upgraded        []SBOMDiffEntry `json:"upgraded"`
}

type storedSBOMRow struct {
	id          int64
	collectedAt string
	rawJSON     string
}

// GetAppSBOMDiff compares the latest two distinct SBOM snapshots stored for appID.
func (s *Store) GetAppSBOMDiff(ctx context.Context, appID string) (*SBOMDiffResponse, error) {
	var appName, env string
	if err := s.queryRow(ctx, `SELECT name, environment FROM apps WHERE id = ?`, appID).Scan(&appName, &env); err != nil {
		return nil, err
	}

	resp := &SBOMDiffResponse{
		AppID:       appID,
		AppName:     appName,
		Environment: env,
		Added:       []SBOMDiffEntry{},
		Removed:     []SBOMDiffEntry{},
		Upgraded:    []SBOMDiffEntry{},
	}

	snaps := s.loadRecentSBOMRows(ctx, `
		SELECT id, collected_at, raw_sbom_json
		FROM snapshots
		WHERE app_id = ? AND raw_sbom_json != ''
		ORDER BY id DESC
		LIMIT 2
	`, appID)

	filterByApp := false
	if len(snaps) < 2 {
		// Fallback for secondary apps sharing a multi-app host snapshot
		hostSnaps := s.loadRecentSBOMRows(ctx, `
			SELECT id, collected_at, raw_sbom_json
			FROM snapshots
			WHERE host_id IN (SELECT DISTINCT host_id FROM components WHERE app_id = ?) AND raw_sbom_json != ''
			ORDER BY id DESC
			LIMIT 2
		`, appID)
		if len(hostSnaps) > len(snaps) {
			snaps = hostSnaps
			filterByApp = true
		}
	}

	if len(snaps) == 0 {
		// Fall back to current live component count when no raw SBOM blobs exist yet
		var cnt int
		_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE app_id = ?`, appID).Scan(&cnt)
		resp.UnchangedCount = cnt
		return resp, nil
	}

	latest := snaps[0]
	resp.ToSnapshotID = latest.id
	resp.ToCollectedAt = latest.collectedAt
	latestMap := parseSBOMComponentMap(latest.rawJSON, appName, filterByApp)

	if len(snaps) < 2 {
		resp.UnchangedCount = len(latestMap)
		return resp, nil
	}

	prev := snaps[1]
	resp.HasPrevious = true
	resp.FromSnapshotID = prev.id
	resp.FromCollectedAt = prev.collectedAt
	prevMap := parseSBOMComponentMap(prev.rawJSON, appName, filterByApp)

	for key, cur := range latestMap {
		old, existed := prevMap[key]
		if !existed {
			resp.Added = append(resp.Added, SBOMDiffEntry{
				Name:      cur.Name,
				Ecosystem: cur.Ecosystem,
				Type:      cur.Type,
				Version:   cur.Version,
				PURL:      cur.PURL,
				SourceDir: cur.SourceDir,
			})
			continue
		}
		if cur.Version != old.Version {
			resp.Upgraded = append(resp.Upgraded, SBOMDiffEntry{
				Name:       cur.Name,
				Ecosystem:  cur.Ecosystem,
				Type:       cur.Type,
				OldVersion: old.Version,
				NewVersion: cur.Version,
				PURL:       cur.PURL,
				SourceDir:  cur.SourceDir,
			})
		} else {
			resp.UnchangedCount++
		}
	}

	for key, old := range prevMap {
		if _, exists := latestMap[key]; !exists {
			resp.Removed = append(resp.Removed, SBOMDiffEntry{
				Name:      old.Name,
				Ecosystem: old.Ecosystem,
				Type:      old.Type,
				Version:   old.Version,
				PURL:      old.PURL,
				SourceDir: old.SourceDir,
			})
		}
	}

	sortDiffEntries := func(items []SBOMDiffEntry) {
		sort.Slice(items, func(i, j int) bool {
			if items[i].Ecosystem != items[j].Ecosystem {
				return items[i].Ecosystem < items[j].Ecosystem
			}
			return items[i].Name < items[j].Name
		})
	}
	sortDiffEntries(resp.Added)
	sortDiffEntries(resp.Removed)
	sortDiffEntries(resp.Upgraded)

	resp.AddedCount = len(resp.Added)
	resp.RemovedCount = len(resp.Removed)
	resp.UpgradedCount = len(resp.Upgraded)
	return resp, nil
}

func (s *Store) loadRecentSBOMRows(ctx context.Context, query string, args ...any) []storedSBOMRow {
	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []storedSBOMRow
	for rows.Next() {
		var r storedSBOMRow
		if err := rows.Scan(&r.id, &r.collectedAt, &r.rawJSON); err == nil {
			out = append(out, r)
		}
	}
	return out
}

type parsedDiffComp struct {
	Name      string
	Version   string
	Ecosystem string
	Type      string
	PURL      string
	SourceDir string
}

func parseSBOMComponentMap(rawJSON, appName string, filterByApp bool) map[string]parsedDiffComp {
	out := map[string]parsedDiffComp{}
	var bom model.CycloneDXBOM
	if err := json.Unmarshal([]byte(rawJSON), &bom); err != nil {
		return out
	}
	for _, c := range bom.Components {
		if c.Name == "" {
			continue
		}
		if filterByApp {
			if tagged := c.GetProperty("karon:app"); tagged != "" && !strings.EqualFold(tagged, appName) {
				continue
			}
		}
		eco := c.GetProperty("karon:ecosystem")
		if eco == "" {
			eco = c.Type
		}
		key := strings.ToLower(eco) + "|" + strings.ToLower(c.Name)
		out[key] = parsedDiffComp{
			Name:      c.Name,
			Version:   c.Version,
			Ecosystem: eco,
			Type:      c.Type,
			PURL:      c.PURL,
			SourceDir: c.GetProperty("karon:source_dir"),
		}
	}
	return out
}

// Ensure sql.ErrNoRows import stays clean if refactored.
var _ = sql.ErrNoRows
