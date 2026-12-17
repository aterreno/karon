package server

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
)

// CurrentSchemaVersion tracks the audited database schema revision for safe zero-downtime upgrades.
const CurrentSchemaVersion = 11

// Stable 64-bit PostgreSQL advisory lock IDs coordinating multi-replica karon-server HA deployments.
const (
	LockIDPeriodicCVESync int64 = 741852963001
	LockIDPeriodicPrune   int64 = 741852963002
	LockIDSlackDigest     int64 = 741852963003
	LockIDOTLPExport      int64 = 741852963004
	LockIDDXSync          int64 = 741852963005
	LockIDServiceNowSync  int64 = 741852963006
)

// RunScheduledDXSync acquires the HA advisory lock and runs one idempotent GetDX catalog upsert pass.
// Returns (res, ran, err) where ran=false means another replica currently holds LockIDDXSync.
func (s *Store) RunScheduledDXSync(ctx context.Context, cfg DXConfig) (*DXSyncResponse, bool, error) {
	if strings.TrimSpace(cfg.APIToken) == "" {
		return nil, false, nil
	}
	unlock, ok := s.TryAdvisoryLock(ctx, LockIDDXSync)
	if !ok {
		return nil, false, nil
	}
	defer unlock()
	res, err := s.PushDXCatalog(ctx, cfg)
	return res, true, err
}

// RunScheduledServiceNowSync acquires the HA advisory lock and runs one idempotent ServiceNow CMDB/Incident sync pass.
// Returns (res, ran, err) where ran=false means another replica currently holds LockIDServiceNowSync.
func (s *Store) RunScheduledServiceNowSync(ctx context.Context, cfg ServiceNowConfig) (*ServiceNowPreviewResponse, bool, error) {
	if strings.TrimSpace(cfg.InstanceURL) == "" || strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
		return nil, false, nil
	}
	unlock, ok := s.TryAdvisoryLock(ctx, LockIDServiceNowSync)
	if !ok {
		return nil, false, nil
	}
	defer unlock()
	res, err := s.PushServiceNow(ctx, cfg)
	return res, true, err
}

func (s *Store) recordSchemaMigration(ctx context.Context) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.exec(ctx, `
		INSERT INTO schema_migrations (version, name, applied_at)
		VALUES (?, ?, ?)
		ON CONFLICT(version) DO NOTHING
	`, CurrentSchemaVersion, "v1.0.0_ha_agents_fleet_health", nowStr)
}

// SchemaVersion returns the highest applied migration version recorded in schema_migrations.
func (s *Store) SchemaVersion(ctx context.Context) int {
	var ver int
	if err := s.queryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&ver); err != nil {
		return 0
	}
	return ver
}

// TryAdvisoryLock attempts to acquire a non-blocking distributed lock for singleton background work
// when running multiple karon-server replicas against a shared PostgreSQL database.
// On single-writer SQLite deployments, this always succeeds immediately.
func (s *Store) TryAdvisoryLock(ctx context.Context, lockID int64) (func(), bool) {
	if s.dialect != dialectPostgres {
		return func() {}, true
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return func() {}, false
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, lockID).Scan(&acquired); err != nil || !acquired {
		_ = conn.Close()
		return func() {}, false
	}
	unlock := func() {
		uCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(uCtx, `SELECT pg_advisory_unlock($1)`, lockID)
		_ = conn.Close()
	}
	return unlock, true
}

// BackupSQLite writes a consistent hot snapshot of the SQLite database using VACUUM INTO.
func (s *Store) BackupSQLite(ctx context.Context, destPath string) error {
	if s.dialect == dialectPostgres {
		return fmt.Errorf("hot file backup is for SQLite backends; for PostgreSQL use pg_dump")
	}
	cleanDest := filepath.Clean(strings.TrimSpace(destPath))
	if cleanDest == "" || cleanDest == "." {
		return fmt.Errorf("backup destination path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(cleanDest), 0o750); err != nil {
		return fmt.Errorf("prepare backup directory: %w", err)
	}
	_ = os.Remove(cleanDest)
	if _, err := s.exec(ctx, `VACUUM INTO ?`, cleanDest); err != nil {
		return fmt.Errorf("sqlite vacuum backup: %w", err)
	}
	return nil
}

// AgentHeartbeat captures live telemetry and optional mTLS client certificate expiry on every snapshot ingest.
type AgentHeartbeat struct {
	AgentID       string
	HostID        string
	Hostname      string
	AppID         string
	AgentVersion  string
	Platform      string
	OSName        string
	SyftAvailable bool
	SyftVersion   string
	DurationMS    int64
	MTLSIdentity  string
	MTLSCertExp   time.Time
}

// AgentHealthView represents one connected karon-agent (or agentless collector) in the Fleet Health view.
type AgentHealthView struct {
	AgentID           string `json:"agent_id"`
	HostID            string `json:"host_id"`
	Hostname          string `json:"hostname"`
	AppID             string `json:"app_id"`
	AgentVersion      string `json:"agent_version"`
	Platform          string `json:"platform"`
	OSName            string `json:"os_name"`
	SyftAvailable     bool   `json:"syft_available"`
	SyftVersion       string `json:"syft_version,omitempty"`
	LastDurationMS    int64  `json:"last_duration_ms"`
	MTLSIdentity      string `json:"mtls_cn,omitempty"`
	MTLSCertNotAfter  string `json:"mtls_cert_not_after,omitempty"`
	MTLSDaysRemaining *int   `json:"mtls_days_remaining,omitempty"`
	MTLSStatus        string `json:"mtls_status"` // valid, expiring_soon, expired, none
	Status            string `json:"status"`      // online, stale, offline
	VersionDrift      bool   `json:"version_drift"`
	SnapshotCount     int64  `json:"snapshot_count"`
	FirstSeenAt       string `json:"first_seen_at"`
	LastSeenAt        string `json:"last_seen_at"`
}

// AgentFleetSummary summarizes the entire connected agent fleet for SRE & InfoSec operators.
type AgentFleetSummary struct {
	ServerVersion      string            `json:"server_version"`
	TotalAgents        int               `json:"total_agents"`
	OnlineAgents       int               `json:"online_agents"`
	StaleAgents        int               `json:"stale_agents"`
	OfflineAgents      int               `json:"offline_agents"`
	MTLSAuthenticated  int               `json:"mtls_authenticated"`
	MTLSExpiringSoon   int               `json:"mtls_expiring_soon"`
	MTLSExpired        int               `json:"mtls_expired"`
	VersionDriftAgents int               `json:"version_drift_agents"`
	SyftEnabledAgents  int               `json:"syft_enabled_agents"`
	Agents             []AgentHealthView `json:"agents"`
}

// RecordAgentHeartbeat upserts live agent telemetry and peer mTLS certificate expiry metadata.
func (s *Store) RecordAgentHeartbeat(ctx context.Context, snap *model.Snapshot, appID, mtlsCN string, mtlsNotAfter time.Time) error {
	if snap == nil {
		return nil
	}
	agentID := strings.TrimSpace(snap.AgentID)
	if agentID == "" {
		agentID = strings.TrimSpace(snap.Host.Hostname)
	}
	if agentID == "" {
		return nil
	}
	hostID := snap.Host.MachineID
	if hostID == "" {
		hostID = snap.Host.Hostname
	}
	if hostID == "" {
		hostID = agentID
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	syftInt := 0
	if snap.Scanner.SyftAvailable {
		syftInt = 1
	}
	certExpStr := ""
	if !mtlsNotAfter.IsZero() {
		certExpStr = mtlsNotAfter.UTC().Format(time.RFC3339)
	}
	osLabel := strings.TrimSpace(snap.Host.OSName + " " + snap.Host.OSVersion)
	_, err := s.exec(ctx, `
		INSERT INTO agents (
			agent_id, host_id, hostname, app_id, agent_version, platform, os_name,
			syft_available, syft_version, last_duration_ms, mtls_cn, mtls_cert_not_after,
			snapshot_count, first_seen_at, last_seen_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET
			host_id = excluded.host_id,
			hostname = excluded.hostname,
			app_id = excluded.app_id,
			agent_version = excluded.agent_version,
			platform = excluded.platform,
			os_name = excluded.os_name,
			syft_available = excluded.syft_available,
			syft_version = excluded.syft_version,
			last_duration_ms = excluded.last_duration_ms,
			mtls_cn = CASE WHEN excluded.mtls_cn != '' THEN excluded.mtls_cn ELSE agents.mtls_cn END,
			mtls_cert_not_after = CASE WHEN excluded.mtls_cert_not_after != '' THEN excluded.mtls_cert_not_after ELSE agents.mtls_cert_not_after END,
			snapshot_count = agents.snapshot_count + 1,
			last_seen_at = excluded.last_seen_at
	`, agentID, hostID, snap.Host.Hostname, appID, snap.AgentVersion, snap.Host.Platform, osLabel,
		syftInt, snap.Scanner.SyftVersion, snap.Scanner.DurationMS, mtlsCN, certExpStr, nowStr, nowStr)
	return err
}

// ListAgentHealth returns live fleet health, agent version drift, and peer mTLS certificate expiry status.
func (s *Store) ListAgentHealth(ctx context.Context) (*AgentFleetSummary, error) {
	serverVer := version.Normalized()
	summary := &AgentFleetSummary{
		ServerVersion: serverVer,
		Agents:        []AgentHealthView{},
	}

	rows, err := s.query(ctx, `
		SELECT agent_id, host_id, hostname, app_id, agent_version, platform, os_name,
		       syft_available, syft_version, last_duration_ms, mtls_cn, mtls_cert_not_after,
		       snapshot_count, first_seen_at, last_seen_at
		FROM agents
		ORDER BY last_seen_at DESC, agent_id ASC
	`)
	if err != nil {
		return summary, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	for rows.Next() {
		var a AgentHealthView
		var syftInt int
		if err := rows.Scan(
			&a.AgentID, &a.HostID, &a.Hostname, &a.AppID, &a.AgentVersion, &a.Platform, &a.OSName,
			&syftInt, &a.SyftVersion, &a.LastDurationMS, &a.MTLSIdentity, &a.MTLSCertNotAfter,
			&a.SnapshotCount, &a.FirstSeenAt, &a.LastSeenAt,
		); err != nil {
			continue
		}
		a.SyftAvailable = syftInt == 1
		if a.SyftAvailable {
			summary.SyftEnabledAgents++
		}

		// Connectivity health: online (<10m), stale (10m-60m), offline (>60m)
		a.Status = "offline"
		if ts, err := time.Parse(time.RFC3339, a.LastSeenAt); err == nil {
			age := now.Sub(ts)
			switch {
			case age <= 10*time.Minute:
				a.Status = "online"
				summary.OnlineAgents++
			case age <= 60*time.Minute:
				a.Status = "stale"
				summary.StaleAgents++
			default:
				a.Status = "offline"
				summary.OfflineAgents++
			}
		} else {
			summary.OfflineAgents++
		}

		// Peer mTLS certificate expiry classification
		a.MTLSStatus = "none"
		if a.MTLSIdentity != "" {
			summary.MTLSAuthenticated++
			a.MTLSStatus = "valid"
		}
		if a.MTLSCertNotAfter != "" {
			if exp, err := time.Parse(time.RFC3339, a.MTLSCertNotAfter); err == nil {
				days := int(math.Floor(exp.Sub(now).Hours() / 24))
				a.MTLSDaysRemaining = &days
				switch {
				case days <= 0:
					a.MTLSStatus = "expired"
					summary.MTLSExpired++
				case days <= 30:
					a.MTLSStatus = "expiring_soon"
					summary.MTLSExpiringSoon++
				default:
					a.MTLSStatus = "valid"
				}
			}
		}

		// Version drift detection (ignores "-posix" probe suffix when major.minor.patch matches server)
		baseAgentVer := strings.TrimPrefix(strings.Split(a.AgentVersion, "-")[0], "v")
		baseServerVer := strings.TrimPrefix(strings.Split(serverVer, "-")[0], "v")
		if baseAgentVer != "" && baseServerVer != "" && baseServerVer != "dev" && baseAgentVer != baseServerVer {
			a.VersionDrift = true
			summary.VersionDriftAgents++
		}

		summary.Agents = append(summary.Agents, a)
	}
	summary.TotalAgents = len(summary.Agents)
	return summary, nil
}
