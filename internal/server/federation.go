package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
)

// FederationHubConfig configures a spoke/enclave karon-server to ship signed gzipped delta rollups to a central hub.
type FederationHubConfig struct {
	HubURL        string // e.g. https://karon-hub.corp.internal:8080
	EnclaveID     string // e.g. pci-cde-eu, mainframe-dmz
	Region        string // e.g. eu-west-2, dc1-onprem
	Description   string
	APIKey        string // Optional Bearer token accepted by hub
	SigningSecret string // Shared HMAC-SHA256 signing key for tamper-evident rollup authentication
}

func (c FederationHubConfig) Enabled() bool {
	return strings.TrimSpace(c.HubURL) != "" && strings.TrimSpace(c.EnclaveID) != ""
}

// EnclaveRollupBundle is a signed, compressed rollup shipped from a segmented enclave relay to a central hub.
type EnclaveRollupBundle struct {
	EnclaveID      string           `json:"enclave_id"`
	Region         string           `json:"region,omitempty"`
	Description    string           `json:"description,omitempty"`
	GeneratedAt    string           `json:"generated_at"`
	AppsCount      int              `json:"apps_count"`
	HostsCount     int              `json:"hosts_count"`
	ProcessesCount int              `json:"processes_count"`
	KEVCount       int              `json:"kev_count"`
	CriticalCVEs   int              `json:"critical_cves"`
	EOLProcesses   int              `json:"eol_processes"`
	Snapshots      []model.Snapshot `json:"snapshots,omitempty"`
}

// EnclaveStatusView represents a federated spoke enclave reporting into a central corporate Karon hub.
type EnclaveStatusView struct {
	EnclaveID      string `json:"enclave_id"`
	Region         string `json:"region"`
	Description    string `json:"description,omitempty"`
	AppsCount      int    `json:"apps_count"`
	HostsCount     int    `json:"hosts_count"`
	ProcessesCount int    `json:"processes_count"`
	KEVCount       int    `json:"kev_count"`
	CriticalCVEs   int    `json:"critical_cves"`
	EOLProcesses   int    `json:"eol_processes"`
	PayloadSHA256  string `json:"payload_sha256"`
	LastRollupAt   string `json:"last_rollup_at"`
	Status         string `json:"status"` // online, stale, offline
}

// SignRollupHMAC computes "sha256=<hex>" HMAC-SHA256 over the exact serialized rollup payload bytes.
func SignRollupHMAC(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyRollupHMAC verifies the X-Karon-Enclave-Signature header in constant time.
func VerifyRollupHMAC(secret, sigHeader string, payload []byte) bool {
	if strings.TrimSpace(secret) == "" {
		return true
	}
	expected := SignRollupHMAC(secret, payload)
	return hmac.Equal([]byte(strings.TrimSpace(sigHeader)), []byte(expected))
}

// BuildEnclaveRollup packages this enclave's current live KPIs and latest host snapshots into a federation rollup bundle.
func (s *Store) BuildEnclaveRollup(ctx context.Context, enclaveID, region, description string) (*EnclaveRollupBundle, error) {
	ov, err := s.GetOverview(ctx)
	if err != nil {
		return nil, err
	}
	apps, _ := s.ListApps(ctx, "", "", "")
	hosts, _ := s.ListHosts(ctx, "")
	hostByID := make(map[string]HostSummary, len(hosts))
	for _, h := range hosts {
		hostByID[h.ID] = h
	}
	procs, _ := s.queryProcesses(ctx, "")
	procsByAppHost := make(map[string][]model.ProcessInfo)
	for _, p := range procs {
		k := p.AppID + "|" + p.HostID
		procsByAppHost[k] = append(procsByAppHost[k], model.ProcessInfo{
			PID:            int32(p.PID),
			Name:           p.Name,
			Runtime:        p.Runtime,
			RuntimeVersion: p.RuntimeVersion,
			Framework:      p.Framework,
			ServedDir:      p.ServedDir,
			AppName:        p.AppName,
			Exposure:       p.Exposure,
			GitRepo:        p.GitRepo,
			GitCommit:      p.GitCommit,
			ImageRef:       p.ImageRef,
			ImageSpec:      p.ImageSpec,
			ImageSigned:    p.ImageSigned,
			IsUnmapped:     p.IsUnmapped,
		})
	}

	var snaps []model.Snapshot
	for _, a := range apps {
		for k, pList := range procsByAppHost {
			parts := strings.SplitN(k, "|", 2)
			if len(parts) != 2 || parts[0] != a.ID {
				continue
			}
			hv := hostByID[parts[1]]
			tags := map[string]string{"enclave": enclaveID}
			if region != "" {
				tags["enclave_region"] = region
			}
			snaps = append(snaps, model.Snapshot{
				SchemaVersion: "1.0",
				AgentID:       "enclave:" + enclaveID + ":" + hv.Hostname,
				CollectedAt:   time.Now().UTC(),
				App: model.AppMeta{
					Name:         a.Name,
					Environment:  a.Environment,
					Team:         a.Team,
					Owner:        a.Owner,
					BusinessUnit: a.BusinessUnit,
					Criticality:  a.Criticality,
					Tags:         tags,
				},
				Host: model.HostInfo{
					Hostname:  hv.Hostname,
					MachineID: enclaveID + "/" + firstNonEmpty(hv.ID, hv.Hostname),
					OS:        hv.OS,
					OSName:    hv.OSName,
					OSVersion: hv.OSVersion,
					OSDistro:  hv.OSDistro,
					Arch:      hv.Arch,
					Platform:  hv.Platform,
				},
				Processes: pList,
			})
		}
	}

	return &EnclaveRollupBundle{
		EnclaveID:      strings.TrimSpace(enclaveID),
		Region:         strings.TrimSpace(region),
		Description:    strings.TrimSpace(description),
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		AppsCount:      ov.TotalApps,
		HostsCount:     ov.TotalHosts,
		ProcessesCount: ov.TotalProcesses,
		KEVCount:       ov.KEVCount,
		CriticalCVEs:   ov.SeverityCounts["CRITICAL"],
		EOLProcesses:   ov.EOLProcesses,
		Snapshots:      snaps,
	}, nil
}

// ShipEnclaveRollup builds, gzip-compresses, HMAC-signs, and POSTs a delta rollup bundle to the central Karon hub.
func (s *Store) ShipEnclaveRollup(ctx context.Context, cfg FederationHubConfig, client *http.Client) (*EnclaveRollupBundle, error) {
	if !cfg.Enabled() {
		return nil, fmt.Errorf("federation hub URL and enclave_id are required")
	}
	if err := validateHTTPURL(cfg.HubURL); err != nil {
		return nil, err
	}
	bundle, err := s.BuildEnclaveRollup(ctx, cfg.EnclaveID, cfg.Region, cfg.Description)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(raw); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(strings.TrimSpace(cfg.HubURL), "/") + "/api/v1/federation/rollup"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(gzBuf.Bytes()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
	}
	if strings.TrimSpace(cfg.SigningSecret) != "" {
		req.Header.Set("X-Karon-Enclave-Signature", SignRollupHMAC(cfg.SigningSecret, raw))
	}
	if client == nil {
		client = newSafeOutboundHTTPClient(20 * time.Second)
	}
	resp, err := client.Do(req)
	if err != nil {
		return bundle, fmt.Errorf("ship federation rollup: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return bundle, fmt.Errorf("federation hub returned HTTP %d", resp.StatusCode)
	}
	return bundle, nil
}

// IngestEnclaveRollup validates and merges an enclave rollup bundle into the central hub database.
func (s *Store) IngestEnclaveRollup(ctx context.Context, bundle *EnclaveRollupBundle, rawPayload []byte) error {
	if bundle == nil || strings.TrimSpace(bundle.EnclaveID) == "" {
		return fmt.Errorf("enclave_id is required")
	}
	// Replay window check when GeneratedAt is provided (±15 minutes skew allowance)
	if ts := strings.TrimSpace(bundle.GeneratedAt); ts != "" {
		if gen, err := time.Parse(time.RFC3339, ts); err == nil {
			if diff := time.Since(gen); diff > 15*time.Minute || diff < -15*time.Minute {
				return fmt.Errorf("rollup timestamp outside ±15m replay window")
			}
		}
	}
	for i := range bundle.Snapshots {
		snap := bundle.Snapshots[i]
		if snap.App.Tags == nil {
			snap.App.Tags = map[string]string{}
		}
		snap.App.Tags["enclave"] = bundle.EnclaveID
		if _, err := s.IngestSnapshot(ctx, &snap); err != nil {
			return fmt.Errorf("ingest enclave snapshot %d: %w", i, err)
		}
	}
	sum := sha256.Sum256(rawPayload)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.exec(ctx, `
		INSERT INTO federation_enclaves (
			enclave_id, region, description, apps_count, hosts_count, processes_count,
			kev_count, critical_cves, eol_processes, payload_sha256, last_rollup_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(enclave_id) DO UPDATE SET
			region=excluded.region, description=excluded.description, apps_count=excluded.apps_count,
			hosts_count=excluded.hosts_count, processes_count=excluded.processes_count,
			kev_count=excluded.kev_count, critical_cves=excluded.critical_cves,
			eol_processes=excluded.eol_processes, payload_sha256=excluded.payload_sha256,
			last_rollup_at=excluded.last_rollup_at
	`, bundle.EnclaveID, bundle.Region, bundle.Description, bundle.AppsCount, bundle.HostsCount,
		bundle.ProcessesCount, bundle.KEVCount, bundle.CriticalCVEs, bundle.EOLProcesses,
		hex.EncodeToString(sum[:]), nowStr)
	return err
}

// ListFederationEnclaves returns all segmented enclaves reporting into this central Karon hub.
func (s *Store) ListFederationEnclaves(ctx context.Context) ([]EnclaveStatusView, error) {
	rows, err := s.query(ctx, `
		SELECT enclave_id, region, description, apps_count, hosts_count, processes_count,
		       kev_count, critical_cves, eol_processes, payload_sha256, last_rollup_at
		FROM federation_enclaves
		ORDER BY last_rollup_at DESC, enclave_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EnclaveStatusView, 0)
	now := time.Now().UTC()
	for rows.Next() {
		var e EnclaveStatusView
		if rows.Scan(&e.EnclaveID, &e.Region, &e.Description, &e.AppsCount, &e.HostsCount,
			&e.ProcessesCount, &e.KEVCount, &e.CriticalCVEs, &e.EOLProcesses, &e.PayloadSHA256, &e.LastRollupAt) != nil {
			continue
		}
		e.Status = "online"
		if t, err := time.Parse(time.RFC3339, e.LastRollupAt); err == nil {
			age := now.Sub(t)
			if age > 2*time.Hour {
				e.Status = "offline"
			} else if age > 30*time.Minute {
				e.Status = "stale"
			}
		}
		out = append(out, e)
	}
	return out, nil
}
