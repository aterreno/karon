package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/karon-sh/karon/internal/model"
	"github.com/karon-sh/karon/internal/version"
	_ "modernc.org/sqlite"
)

// Store wraps SQLite or PostgreSQL persistence for Karon's tech landscape & CVE inventory.
type Store struct {
	db            *sql.DB
	dialect       dbDialect
	kev           *KEVCatalog
	epss          *EPSSClient
	lastMetricsAt atomic.Int64 // Unix seconds of last automatic post-ingest daily_metrics roll-up
}

// OpenStore opens either a PostgreSQL database (when dbPathOrDSN starts with postgres:// or postgresql://)
// or an embedded zero-CGO SQLite database file (default for single-node & local deployments).
func OpenStore(dbPathOrDSN string) (*Store, error) {
	var (
		db      *sql.DB
		err     error
		dialect dbDialect
	)

	if isPostgresDSN(dbPathOrDSN) {
		dialect = dialectPostgres
		db, err = sql.Open("pgx", dbPathOrDSN)
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(30 * time.Minute)
		pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = db.PingContext(pingCtx)
		cancel()
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("ping postgres: %w", err)
		}
	} else {
		dialect = dialectSQLite
		dsn := dbPathOrDSN
		if !strings.Contains(dsn, "?") {
			dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=auto_vacuum(INCREMENTAL)"
		}
		db, err = sql.Open("sqlite", dsn)
		if err != nil {
			return nil, fmt.Errorf("open sqlite %s: %w", dbPathOrDSN, err)
		}
		db.SetMaxOpenConns(1) // SQLite serializes writes cleanly with single writer conn
	}

	s := &Store{db: db, dialect: dialect, kev: NewKEVCatalog(), epss: NewEPSSClient()}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// EPSS returns the FIRST.org EPSS client attached to this store.
func (s *Store) EPSS() *EPSSClient {
	return s.epss
}

// Dialect returns the active storage backend ("sqlite" or "postgres").
func (s *Store) Dialect() string {
	if s.dialect == "" {
		return string(dialectSQLite)
	}
	return string(s.dialect)
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, rebindSQL(s.dialect, q), args...)
}

func (s *Store) query(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, rebindSQL(s.dialect, q), args...)
}

func (s *Store) queryRow(ctx context.Context, q string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, rebindSQL(s.dialect, q), args...)
}

func (s *Store) txExec(ctx context.Context, tx *sql.Tx, q string, args ...any) (sql.Result, error) {
	return tx.ExecContext(ctx, rebindSQL(s.dialect, q), args...)
}

func (s *Store) txQueryRow(ctx context.Context, tx *sql.Tx, q string, args ...any) *sql.Row {
	return tx.QueryRowContext(ctx, rebindSQL(s.dialect, q), args...)
}

// KEV returns the CISA Known Exploited Vulnerabilities catalog attached to this store.
func (s *Store) KEV() *KEVCatalog {
	return s.kev
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	// Serialize concurrent multi-replica PostgreSQL startup migrations via a dedicated advisory lock connection.
	if s.dialect == dialectPostgres {
		conn, err := s.db.Conn(context.Background())
		if err == nil {
			defer conn.Close()
			if _, lerr := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(74616761726967)`); lerr == nil {
				defer func() { _, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(74616761726967)`) }()
			}
		}
	}
	for _, stmt := range schemaStatements(s.dialect) {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate (%s): %w", s.dialect, err)
		}
	}
	// Idempotent column migrations for pre-existing databases
	if s.dialect == dialectPostgres {
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS artifact_modified_at TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS is_unmapped INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS listening_bindings_json TEXT NOT NULL DEFAULT '[]'`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS exposure TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS git_repo TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS git_commit TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS image_ref TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS image_spec TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN IF NOT EXISTS image_signed INTEGER NOT NULL DEFAULT -1`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN IF NOT EXISTS license_id TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN IF NOT EXISTS license_risk TEXT NOT NULL DEFAULT 'unknown'`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN IF NOT EXISTS loaded_in_memory INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS sbom_sha256 TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS is_kev INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS epss_score DOUBLE PRECISION NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION NOT NULL DEFAULT 0`)
	} else {
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN artifact_modified_at TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN is_unmapped INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN listening_bindings_json TEXT NOT NULL DEFAULT '[]'`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN exposure TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN git_repo TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN git_commit TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN image_ref TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN image_spec TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE processes ADD COLUMN image_signed INTEGER NOT NULL DEFAULT -1`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN license_id TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN license_risk TEXT NOT NULL DEFAULT 'unknown'`)
		_, _ = s.db.Exec(`ALTER TABLE components ADD COLUMN loaded_in_memory INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE snapshots ADD COLUMN sbom_sha256 TEXT NOT NULL DEFAULT ''`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN is_kev INTEGER NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN epss_score REAL NOT NULL DEFAULT 0`)
		_, _ = s.db.Exec(`ALTER TABLE vulnerabilities ADD COLUMN epss_percentile REAL NOT NULL DEFAULT 0`)
	}
	// Idempotent multi-tenant tenant_id column migrations (defaults to 'default' for single-tenant OSS)
	for _, tbl := range TenantScopedTables {
		if s.dialect == dialectPostgres {
			_, _ = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default'`, tbl))
		} else {
			_, _ = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'`, tbl))
		}
		_, _ = s.db.Exec(fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_tenant ON %s(tenant_id)`, tbl, tbl))
	}
	s.recordSchemaMigration(context.Background())
	return nil
}

func makeAppID(name, env string) string {
	n := strings.TrimSpace(name)
	if n == "" {
		n = "unnamed"
	}
	e := strings.TrimSpace(env)
	if e == "" {
		e = "default"
	}
	return strings.ToLower(n + "::" + e)
}

// IngestSnapshot persists a full agent snapshot (app, host, processes, SBOM components).
func (s *Store) IngestSnapshot(ctx context.Context, snap *model.Snapshot) (string, error) {
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = time.Now().UTC()
	}
	nowStr := snap.CollectedAt.UTC().Format(time.RFC3339)

	hostID := snap.Host.MachineID
	if hostID == "" {
		hostID = snap.Host.Hostname
	}
	if hostID == "" {
		hostID = snap.AgentID
	}

	defaultAppID := makeAppID(snap.App.Name, snap.App.Environment)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	tenantID := TenantFromContext(ctx)
	if err := s.ApplyPostgresTenantSession(ctx, tx); err != nil {
		return "", fmt.Errorf("apply postgres tenant session: %w", err)
	}

	// 1. Upsert Host
	ipsJSON, _ := json.Marshal(snap.Host.IPAddresses)
	_, err = s.txExec(ctx, tx, `
		INSERT INTO hosts (id, hostname, os, os_name, os_version, os_distro, kernel_version, arch, platform,
		                   container_id, k8s_namespace, k8s_pod, k8s_node, ip_addresses_json, cpus, memory_mb, last_seen_at, tenant_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			hostname=excluded.hostname, os=excluded.os, os_name=excluded.os_name, os_version=excluded.os_version,
			os_distro=excluded.os_distro, kernel_version=excluded.kernel_version, arch=excluded.arch,
			platform=excluded.platform, container_id=excluded.container_id, k8s_namespace=excluded.k8s_namespace,
			k8s_pod=excluded.k8s_pod, k8s_node=excluded.k8s_node, ip_addresses_json=excluded.ip_addresses_json,
			cpus=excluded.cpus, memory_mb=excluded.memory_mb, last_seen_at=excluded.last_seen_at, tenant_id=excluded.tenant_id
	`, hostID, snap.Host.Hostname, snap.Host.OS, snap.Host.OSName, snap.Host.OSVersion, snap.Host.OSDistro,
		snap.Host.KernelVersion, snap.Host.Arch, snap.Host.Platform, snap.Host.ContainerID,
		snap.Host.K8sNamespace, snap.Host.K8sPod, snap.Host.K8sNode, string(ipsJSON),
		snap.Host.CPUs, snap.Host.MemoryMB, nowStr, tenantID)
	if err != nil {
		return "", fmt.Errorf("upsert host: %w", err)
	}

	// Collect all logical apps represented in this snapshot (default app + any per-process app overrides)
	appsToUpsert := map[string]model.AppMeta{}
	dirToAppID := map[string]string{}
	for _, p := range snap.Processes {
		appName := snap.App.Name
		if p.AppName != "" {
			appName = p.AppName
		}
		aid := makeAppID(appName, snap.App.Environment)
		if _, exists := appsToUpsert[aid]; !exists {
			meta := snap.App
			meta.Name = appName
			appsToUpsert[aid] = meta
		}
		if p.ServedDir != "" {
			dirToAppID[p.ServedDir] = aid
		}
	}
	// Include defaultAppID if any component, TLS cert, or finding falls back to it, or if the snapshot has zero child apps
	if len(appsToUpsert) == 0 {
		appsToUpsert[defaultAppID] = snap.App
	} else {
		for _, c := range snap.SBOM.Components {
			appProp := c.GetProperty("karon:app")
			if appProp != "" {
				if _, mapped := appsToUpsert[makeAppID(appProp, snap.App.Environment)]; mapped {
					continue
				}
			}
			if _, mapped := dirToAppID[c.GetProperty("karon:source_dir")]; !mapped {
				appsToUpsert[defaultAppID] = snap.App
				break
			}
		}
		for _, tc := range snap.TLSCerts {
			if _, mapped := dirToAppID[tc.ServedDir]; !mapped {
				appsToUpsert[defaultAppID] = snap.App
				break
			}
		}
	}
	snapshotAppID := defaultAppID
	if _, ok := appsToUpsert[snapshotAppID]; !ok {
		// Multi-function serverless / pure-mapped host: attribute snapshot history row to first active child app (deterministically)
		childIDs := make([]string, 0, len(appsToUpsert))
		for aid := range appsToUpsert {
			childIDs = append(childIDs, aid)
		}
		sort.Strings(childIDs)
		snapshotAppID = childIDs[0]
	}

	// 2. Detect drift against previous sweep BEFORE replacing current host state
	s.detectAndRecordHostDrift(ctx, tx, hostID, snap.Host.Hostname, defaultAppID, snap.App.Name, nowStr, snap)

	// Upsert Apps & clear stale processes/components/certs atomically
	// Full host sweeps clear all prior processes/components for host_id so stopped apps on shared VMs never linger as ghosts.
	if _, err = s.txExec(ctx, tx, `DELETE FROM processes WHERE host_id = ?`, hostID); err != nil {
		return "", err
	}
	if _, err = s.txExec(ctx, tx, `DELETE FROM components WHERE host_id = ?`, hostID); err != nil {
		return "", err
	}
	if _, err = s.txExec(ctx, tx, `DELETE FROM tls_certs WHERE host_id = ?`, hostID); err != nil {
		return "", err
	}
	if _, err = s.txExec(ctx, tx, `DELETE FROM service_edges WHERE source_host_id = ?`, hostID); err != nil {
		return "", err
	}
	if _, err = s.txExec(ctx, tx, `DELETE FROM security_findings WHERE host_id = ?`, hostID); err != nil {
		return "", err
	}

	tagsJSON, _ := json.Marshal(snap.App.Tags)
	if snap.App.Tags == nil {
		tagsJSON = []byte("{}")
	}
	for aid, meta := range appsToUpsert {
		crit := meta.Criticality
		if crit == "" {
			crit = "tier-2"
		}
		_, err = s.txExec(ctx, tx, `
			INSERT INTO apps (id, name, environment, team, owner, business_unit, criticality, tags_json, last_seen_at, tenant_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				team=excluded.team, owner=excluded.owner, business_unit=excluded.business_unit,
				criticality=excluded.criticality, tags_json=excluded.tags_json, last_seen_at=excluded.last_seen_at,
				tenant_id=excluded.tenant_id
		`, aid, meta.Name, meta.Environment, meta.Team, meta.Owner, meta.BusinessUnit, crit, string(tagsJSON), nowStr, tenantID)
		if err != nil {
			return "", fmt.Errorf("upsert app %s: %w", aid, err)
		}
	}

	// 3. Insert live Processes
	for _, p := range snap.Processes {
		appName := snap.App.Name
		if p.AppName != "" {
			appName = p.AppName
		}
		aid := makeAppID(appName, snap.App.Environment)
		portsJSON, _ := json.Marshal(p.ListeningPorts)
		if p.ListeningPorts == nil {
			portsJSON = []byte("[]")
		}
		bindingsJSON, _ := json.Marshal(p.ListeningBindings)
		if p.ListeningBindings == nil {
			bindingsJSON = []byte("[]")
		}
		exp := p.Exposure
		if exp == "" {
			if len(p.ListeningPorts) > 0 {
				exp = "network"
			} else {
				exp = "none"
			}
		}
		startedStr := ""
		if !p.StartedAt.IsZero() {
			startedStr = p.StartedAt.UTC().Format(time.RFC3339)
		}
		artifactModStr := ""
		if !p.ArtifactModifiedAt.IsZero() {
			artifactModStr = p.ArtifactModifiedAt.UTC().Format(time.RFC3339)
		}
		unmappedInt := 0
		if p.IsUnmapped {
			unmappedInt = 1
		}
		imgSignedInt := -1
		if p.ImageSigned != nil {
			if *p.ImageSigned {
				imgSignedInt = 1
			} else {
				imgSignedInt = 0
			}
		}
		_, err = s.txExec(ctx, tx, `
			INSERT INTO processes (app_id, host_id, pid, ppid, user_name, name, exe, cmdline, cwd, served_dir,
			                       entrypoint, runtime, runtime_version, runtime_detail, framework,
			                       listening_ports_json, listening_bindings_json, exposure, memory_rss_mb, started_at, artifact_modified_at, is_unmapped,
			                       git_repo, git_commit, image_ref, image_spec, image_signed, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, aid, hostID, p.PID, p.PPID, p.User, p.Name, p.Exe, p.Cmdline, p.Cwd, p.ServedDir,
			p.Entrypoint, p.Runtime, p.RuntimeVersion, p.RuntimeDetail, p.Framework,
			string(portsJSON), string(bindingsJSON), exp, p.MemoryRSSMB, startedStr, artifactModStr, unmappedInt,
			p.GitRepo, p.GitCommit, p.ImageRef, p.ImageSpec, imgSignedInt, nowStr)
		if err != nil {
			return "", fmt.Errorf("insert process: %w", err)
		}
	}

	// 4. Insert SBOM Components
	for _, c := range snap.SBOM.Components {
		srcDir := c.GetProperty("karon:source_dir")
		eco := c.GetProperty("karon:ecosystem")
		scanner := c.GetProperty("karon:scanner")
		lic := c.PrimaryLicense()
		licRisk := ClassifyLicenseRisk(lic).Risk
		aid := defaultAppID
		if appProp := c.GetProperty("karon:app"); appProp != "" {
			if candidate := makeAppID(appProp, snap.App.Environment); appsToUpsert[candidate].Name != "" {
				aid = candidate
			}
		} else if mapped, ok := dirToAppID[srcDir]; ok {
			aid = mapped
		}
		loadedInt := 0
		if strings.EqualFold(c.GetProperty("karon:loaded_in_memory"), "true") {
			loadedInt = 1
		}
		_, err = s.txExec(ctx, tx, `
			INSERT INTO components (app_id, host_id, type, group_name, name, version, purl, ecosystem, source_dir, scanner, license_id, license_risk, loaded_in_memory, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, aid, hostID, c.Type, c.Group, c.Name, c.Version, c.PURL, eco, srcDir, scanner, lic, licRisk, loadedInt, nowStr)
		if err != nil {
			return "", fmt.Errorf("insert component: %w", err)
		}
	}

	// 4b. Insert discovered TLS Certificates
	for _, tc := range snap.TLSCerts {
		aid := defaultAppID
		if mapped, ok := dirToAppID[tc.ServedDir]; ok {
			aid = mapped
		}
		expInt, selfInt, weakInt := 0, 0, 0
		if tc.IsExpired {
			expInt = 1
		}
		if tc.IsSelfSigned {
			selfInt = 1
		}
		if tc.WeakAlgo {
			weakInt = 1
		}
		_, err = s.txExec(ctx, tx, `
			INSERT INTO tls_certs (app_id, host_id, port, source, subject_cn, issuer, not_before, not_after,
			                       days_until_expiry, is_expired, is_self_signed, signature_algo, weak_algo,
			                       status, process_name, served_dir, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, aid, hostID, tc.Port, tc.Source, tc.SubjectCN, tc.Issuer, tc.NotBefore, tc.NotAfter,
			tc.DaysUntilExpiry, expInt, selfInt, tc.SignatureAlgo, weakInt, tc.Status, tc.ProcessName, tc.ServedDir, nowStr)
		if err != nil {
			return "", fmt.Errorf("insert tls cert: %w", err)
		}
	}

	// 4c. Insert live outbound service-to-service / datastore edges
	seenEdge := map[string]bool{}
	for _, p := range snap.Processes {
		appName := snap.App.Name
		if p.AppName != "" {
			appName = p.AppName
		}
		aid := makeAppID(appName, snap.App.Environment)
		for _, oc := range p.OutboundConns {
			if oc.RemoteIP == "" && oc.RemoteHost == "" {
				continue
			}
			proto := oc.Protocol
			if proto == "" {
				proto = "tcp"
			}
			key := fmt.Sprintf("%s|%s|%s|%d", aid, oc.RemoteIP, oc.RemoteHost, oc.RemotePort)
			if seenEdge[key] {
				continue
			}
			seenEdge[key] = true
			_, err = s.txExec(ctx, tx, `
				INSERT INTO service_edges (source_app_id, source_host_id, target_app_id, target_ip, target_host, target_port, protocol, last_seen_at)
				VALUES (?, ?, '', ?, ?, ?, ?, ?)
			`, aid, hostID, oc.RemoteIP, oc.RemoteHost, oc.RemotePort, proto, nowStr)
			if err != nil {
				return "", fmt.Errorf("insert service edge: %w", err)
			}
		}
	}

	// 4d. Insert passive runtime security hardening findings
	for _, sf := range snap.SecurityFindings {
		aid := defaultAppID
		if sf.AppName != "" {
			aid = makeAppID(sf.AppName, snap.App.Environment)
		} else if mapped, ok := dirToAppID[sf.ServedDir]; ok {
			aid = mapped
		}
		_, err = s.txExec(ctx, tx, `
			INSERT INTO security_findings (app_id, host_id, check_id, severity, title, detail, remediation, pid, process_name, served_dir, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, aid, hostID, sf.CheckID, strings.ToUpper(sf.Severity), sf.Title, sf.Detail, sf.Remediation, sf.PID, sf.ProcessName, sf.ServedDir, nowStr)
		if err != nil {
			return "", fmt.Errorf("insert security finding: %w", err)
		}
	}

	// 5. Record Snapshot history with SBOM SHA-256 deduplication (avoids unbounded disk growth on steady-state fleets)
	sbomJSON, _ := json.Marshal(snap.SBOM)
	sum := sha256.Sum256(sbomJSON)
	sbomHash := hex.EncodeToString(sum[:])

	var prevHash string
	_ = s.txQueryRow(ctx, tx, `
		SELECT sbom_sha256 FROM snapshots
		WHERE app_id = ? AND host_id = ?
		ORDER BY id DESC LIMIT 1
	`, snapshotAppID, hostID).Scan(&prevHash)

	storedSBOM := string(sbomJSON)
	if prevHash != "" && prevHash == sbomHash {
		storedSBOM = "" // Unchanged SBOM since previous sweep; omit duplicate blob
	}

	syftInt := 0
	if snap.Scanner.SyftAvailable {
		syftInt = 1
	}
	_, err = s.txExec(ctx, tx, `
		INSERT INTO snapshots (agent_id, app_id, host_id, collected_at, syft_available, syft_version, duration_ms, raw_sbom_json, sbom_sha256)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, snap.AgentID, snapshotAppID, hostID, nowStr, syftInt, snap.Scanner.SyftVersion, snap.Scanner.DurationMS, storedSBOM, sbomHash)
	if err != nil {
		return "", fmt.Errorf("insert snapshot: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}
	// Throttle automatic daily_metrics aggregation to at most once every 5 minutes under high fleet ingest load
	nowUnix := time.Now().UTC().Unix()
	prevUnix := s.lastMetricsAt.Load()
	if prevUnix == 0 || nowUnix-prevUnix >= 300 {
		if s.lastMetricsAt.CompareAndSwap(prevUnix, nowUnix) {
			_ = s.RecordDailyMetrics(ctx)
		}
	}
	return snapshotAppID, nil
}

// --- Query Types & Methods for API / Web UI ---

type CountItem struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type OverviewResponse struct {
	ServerVersion      string         `json:"server_version,omitempty"`
	TotalApps          int            `json:"total_apps"`
	TotalHosts         int            `json:"total_hosts"`
	TotalProcesses     int            `json:"total_processes"`
	TotalComponents    int            `json:"total_components"`
	TotalVulnInstances int            `json:"total_vuln_instances"`
	UniqueCVEs         int            `json:"unique_cves"`
	KEVCount           int            `json:"kev_count"`
	ExploitableCVEs    int            `json:"exploitable_cves"`
	EOLProcesses       int            `json:"eol_processes"`
	EOLHosts           int            `json:"eol_hosts"`
	ShadowProcesses    int            `json:"shadow_processes"`
	LegacyProcesses    int            `json:"legacy_processes"`
	ExpiringCerts      int            `json:"expiring_certs"`
	ExpiredCerts       int            `json:"expired_certs"`
	RecentChanges      int            `json:"recent_changes"`
	HighRiskLicenses   int            `json:"high_risk_licenses"`
	PostureFindings    int            `json:"posture_findings"`
	ActiveVEXCount     int            `json:"active_vex_count"`
	SeverityCounts     map[string]int `json:"severity_counts"`
	RuntimeBreakdown   []CountItem    `json:"runtime_breakdown"`
	OSBreakdown        []CountItem    `json:"os_breakdown"`
	PlatformBreakdown  []CountItem    `json:"platform_breakdown"`
	EnvBreakdown       []CountItem    `json:"env_breakdown"`
	TopVulnerableApps  []AppSummary   `json:"top_vulnerable_apps"`
}

type AppSummary struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Environment        string            `json:"environment"`
	Team               string            `json:"team"`
	Owner              string            `json:"owner"`
	BusinessUnit       string            `json:"business_unit"`
	Criticality        string            `json:"criticality"`
	Tags               map[string]string `json:"tags"`
	LastSeenAt         string            `json:"last_seen_at"`
	HostCount          int               `json:"host_count"`
	ProcessCount       int               `json:"process_count"`
	ComponentCount     int               `json:"component_count"`
	Runtimes           []string          `json:"runtimes"`
	Platforms          []string          `json:"platforms"`
	VulnCounts         map[string]int    `json:"vuln_counts"`
	HasEOL             bool              `json:"has_eol"`
	HasShadow          bool              `json:"has_shadow"`
	OldestArtifactDays int               `json:"oldest_artifact_days"`
}

type ProcessView struct {
	ID                 int64    `json:"id"`
	AppID              string   `json:"app_id"`
	AppName            string   `json:"app_name"`
	Environment        string   `json:"environment"`
	Team               string   `json:"team"`
	BusinessUnit       string   `json:"business_unit"`
	HostID             string   `json:"host_id"`
	Hostname           string   `json:"hostname"`
	Platform           string   `json:"platform"`
	OSName             string   `json:"os_name"`
	OSDistro           string   `json:"os_distro"`
	OSVersion          string   `json:"os_version"`
	PID                int32    `json:"pid"`
	User               string   `json:"user"`
	Name               string   `json:"name"`
	Exe                string   `json:"exe"`
	Cmdline            string   `json:"cmdline"`
	Cwd                string   `json:"cwd"`
	ServedDir          string   `json:"served_dir"`
	Entrypoint         string   `json:"entrypoint"`
	Runtime            string   `json:"runtime"`
	RuntimeVersion     string   `json:"runtime_version"`
	RuntimeDetail      string   `json:"runtime_detail"`
	Framework          string   `json:"framework"`
	ListeningPorts     []uint32 `json:"listening_ports"`
	ListeningBindings  []string `json:"listening_bindings"`
	Exposure           string   `json:"exposure"`
	MemoryRSSMB        float64  `json:"memory_rss_mb"`
	ArtifactModifiedAt string   `json:"artifact_modified_at,omitempty"`
	ArtifactAgeDays    int      `json:"artifact_age_days"`
	IsUnmapped         bool     `json:"is_unmapped"`
	GitRepo            string   `json:"git_repo,omitempty"`
	GitCommit          string   `json:"git_commit,omitempty"`
	ImageRef           string   `json:"image_ref,omitempty"`
	ImageSpec          string   `json:"image_spec,omitempty"`
	ImageSigned        *bool    `json:"image_signed,omitempty"`
	EOLStatus          string   `json:"eol_status"`
	EOLDate            string   `json:"eol_date,omitempty"`
	LatestCycle        string   `json:"latest_cycle,omitempty"`
	OSEOLStatus        string   `json:"os_eol_status"`
	OSEOLDate          string   `json:"os_eol_date,omitempty"`
	OSLatestCycle      string   `json:"os_latest_cycle,omitempty"`
	LastSeenAt         string   `json:"last_seen_at"`
}

type ComponentView struct {
	ID          int64  `json:"id"`
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name"`
	Environment string `json:"environment"`
	HostID      string `json:"host_id"`
	Hostname    string `json:"hostname"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	PURL        string `json:"purl"`
	Ecosystem   string `json:"ecosystem"`
	SourceDir   string `json:"source_dir"`
	Scanner     string `json:"scanner"`
	License        string `json:"license,omitempty"`
	LicenseRisk    string `json:"license_risk,omitempty"`
	LoadedInMemory bool   `json:"loaded_in_memory,omitempty"`
	VulnCount      int    `json:"vuln_count"`
	MaxSeverity    string `json:"max_severity"`
}

type HostSummary struct {
	ID            string   `json:"id"`
	Hostname      string   `json:"hostname"`
	OS            string   `json:"os"`
	OSName        string   `json:"os_name"`
	OSVersion     string   `json:"os_version"`
	OSDistro      string   `json:"os_distro"`
	KernelVersion string   `json:"kernel_version"`
	Arch          string   `json:"arch"`
	Platform      string   `json:"platform"`
	K8sNamespace  string   `json:"k8s_namespace,omitempty"`
	K8sPod        string   `json:"k8s_pod,omitempty"`
	K8sNode       string   `json:"k8s_node,omitempty"`
	IPAddresses   []string `json:"ip_addresses"`
	CPUs          int      `json:"cpus"`
	MemoryMB      uint64   `json:"memory_mb"`
	LastSeenAt    string   `json:"last_seen_at"`
	AppCount      int      `json:"app_count"`
	ProcessCount  int      `json:"process_count"`
	VulnCount     int      `json:"vuln_count"`
	Runtimes      []string `json:"runtimes"`
	OSEOLStatus   string   `json:"os_eol_status"`
	OSEOLDate     string   `json:"os_eol_date,omitempty"`
	OSLatestCycle string   `json:"os_latest_cycle,omitempty"`
}

type RuntimeMatrixRow struct {
	Runtime        string        `json:"runtime"`
	RuntimeVersion string        `json:"runtime_version"`
	EOLStatus      string        `json:"eol_status"`
	EOLDate        string        `json:"eol_date,omitempty"`
	LatestCycle    string        `json:"latest_cycle,omitempty"`
	InstanceCount  int           `json:"instance_count"`
	AppCount       int           `json:"app_count"`
	HostCount      int           `json:"host_count"`
	Apps           []string      `json:"apps"`
	Processes      []ProcessView `json:"processes"`
}

type VulnerabilitySummary struct {
	ID             string             `json:"id"`
	Aliases        []string           `json:"aliases"`
	Severity       string             `json:"severity"`
	CVSSScore      float64            `json:"cvss_score"`
	Summary        string             `json:"summary"`
	Details        string             `json:"details"`
	References     []string           `json:"references"`
	PublishedAt    string             `json:"published_at"`
	Source         string             `json:"source"`
	IsKEV          bool               `json:"is_kev"`
	EPSSScore      float64            `json:"epss_score"`
	EPSSPercentile float64            `json:"epss_percentile"`
	Reachability     string             `json:"reachability"` // internet-exposed, network-exposed, local-only
	ConfirmedLoaded  bool               `json:"confirmed_loaded,omitempty"`
	VEXStatus        string             `json:"vex_status,omitempty"`
	VEXJustification string             `json:"vex_justification,omitempty"`
	VEXExpiresAt     string             `json:"vex_expires_at,omitempty"`
	IsSuppressed     bool               `json:"is_suppressed,omitempty"`
	AffectedApps     int                `json:"affected_apps"`
	AffectedHosts    int                `json:"affected_hosts"`
	BlastRadius      []VulnImpactTarget `json:"blast_radius"`
}

type VulnImpactTarget struct {
	AppID            string `json:"app_id"`
	AppName          string `json:"app_name"`
	Environment      string `json:"environment"`
	Team             string `json:"team"`
	HostID           string `json:"host_id"`
	Hostname         string `json:"hostname"`
	Platform         string `json:"platform"`
	Exposure         string `json:"exposure"`
	LoadedInMemory   bool   `json:"loaded_in_memory,omitempty"`
	VEXStatus        string `json:"vex_status,omitempty"`
	PackageName      string `json:"package_name"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version"`
	Ecosystem        string `json:"ecosystem"`
	SourceDir        string `json:"source_dir"`
	PURL             string `json:"purl"`
}

type AppDetailResponse struct {
	App             AppSummary             `json:"app"`
	Hosts           []HostSummary          `json:"hosts"`
	Processes       []ProcessView          `json:"processes"`
	Components      []ComponentView        `json:"components"`
	Vulnerabilities []VulnerabilitySummary `json:"vulnerabilities"`
	TLSCerts        []TLSCertView          `json:"tls_certs"`
}

// GetOverview returns org-wide landscape KPIs and charts.
func (s *Store) GetOverview(ctx context.Context) (*OverviewResponse, error) {
	ov := &OverviewResponse{
		ServerVersion:  version.Normalized(),
		SeverityCounts: map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
	}

	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM apps`).Scan(&ov.TotalApps)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM hosts`).Scan(&ov.TotalHosts)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM processes`).Scan(&ov.TotalProcesses)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components`).Scan(&ov.TotalComponents)

	// Severity counts across live deployed components
	rows, err := s.query(ctx, `
		SELECT v.severity, COUNT(DISTINCT v.id), COUNT(*)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		GROUP BY v.severity
	`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var sev string
			var uniq, total int
			if err := rows.Scan(&sev, &uniq, &total); err == nil {
				ov.SeverityCounts[sev] += total
				ov.TotalVulnInstances += total
			}
		}
	}
	_ = s.queryRow(ctx, `
		SELECT COUNT(DISTINCT cv.vuln_id)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
	`).Scan(&ov.UniqueCVEs)
	_ = s.queryRow(ctx, `
		SELECT COUNT(DISTINCT v.id)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE v.is_kev = 1
	`).Scan(&ov.KEVCount)
	_ = s.queryRow(ctx, `
		SELECT COUNT(DISTINCT v.id)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE v.is_kev = 1 OR v.epss_score >= 0.10
	`).Scan(&ov.ExploitableCVEs)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM tls_certs WHERE is_expired = 1 OR status = 'expired'`).Scan(&ov.ExpiredCerts)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM tls_certs WHERE is_expired = 0 AND status IN ('expiring_soon', 'warning')`).Scan(&ov.ExpiringCerts)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM change_events`).Scan(&ov.RecentChanges)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE license_risk = 'high'`).Scan(&ov.HighRiskLicenses)
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM security_findings`).Scan(&ov.PostureFindings)
	if activeVEX, err := s.ActiveVEXMap(ctx); err == nil {
		ov.ActiveVEXCount = len(activeVEX)
	}

	ov.RuntimeBreakdown = s.queryCounts(ctx, `
		SELECT CASE WHEN runtime_version != '' THEN runtime || ' ' || runtime_version ELSE runtime END AS lbl, COUNT(*)
		FROM processes WHERE runtime != ''
		GROUP BY lbl ORDER BY COUNT(*) DESC LIMIT 12
	`)
	ov.OSBreakdown = s.queryCounts(ctx, `
		SELECT TRIM(os_name || ' ' || os_version) AS lbl, COUNT(*)
		FROM hosts WHERE os_name != ''
		GROUP BY lbl ORDER BY COUNT(*) DESC LIMIT 10
	`)
	ov.PlatformBreakdown = s.queryCounts(ctx, `
		SELECT platform, COUNT(*) FROM hosts WHERE platform != ''
		GROUP BY platform ORDER BY COUNT(*) DESC
	`)
	ov.EnvBreakdown = s.queryCounts(ctx, `
		SELECT environment, COUNT(*) FROM apps
		GROUP BY environment ORDER BY COUNT(*) DESC
	`)

	// Compute EOL, Shadow/Unmapped, and Legacy (>365d deployed age) counts
	if allProcs, err := s.queryProcesses(ctx, ""); err == nil {
		for _, p := range allProcs {
			if p.EOLStatus == "eol" {
				ov.EOLProcesses++
			}
			if p.IsUnmapped {
				ov.ShadowProcesses++
			}
			if p.ArtifactAgeDays >= 365 {
				ov.LegacyProcesses++
			}
		}
	}
	if allHosts, err := s.ListHosts(ctx, ""); err == nil {
		for _, h := range allHosts {
			if h.OSEOLStatus == "eol" {
				ov.EOLHosts++
			}
		}
	}

	apps, err := s.ListApps(ctx, "", "", "")
	if err == nil {
		sort.Slice(apps, func(i, j int) bool {
			si := apps[i].VulnCounts["CRITICAL"]*100 + apps[i].VulnCounts["HIGH"]*10 + apps[i].VulnCounts["MEDIUM"]
			if apps[i].HasEOL {
				si += 5
			}
			sj := apps[j].VulnCounts["CRITICAL"]*100 + apps[j].VulnCounts["HIGH"]*10 + apps[j].VulnCounts["MEDIUM"]
			if apps[j].HasEOL {
				sj += 5
			}
			if si != sj {
				return si > sj
			}
			return apps[i].Name < apps[j].Name
		})
		if len(apps) > 6 {
			apps = apps[:6]
		}
		ov.TopVulnerableApps = apps
	}

	return ov, nil
}

func (s *Store) queryCounts(ctx context.Context, q string) []CountItem {
	items := []CountItem{}
	rows, err := s.query(ctx, q)
	if err != nil {
		return items
	}
	defer rows.Close()
	for rows.Next() {
		var it CountItem
		if err := rows.Scan(&it.Label, &it.Count); err == nil {
			items = append(items, it)
		}
	}
	return items
}

// ListApps returns all discovered applications with runtime, host, and CVE rollups.
func (s *Store) ListApps(ctx context.Context, envFilter, teamFilter, search string) ([]AppSummary, error) {
	query := `SELECT id, name, environment, team, owner, business_unit, criticality, tags_json, last_seen_at FROM apps WHERE 1=1`
	var args []any
	if envFilter != "" {
		query += ` AND LOWER(environment) = LOWER(?)`
		args = append(args, envFilter)
	}
	if teamFilter != "" {
		query += ` AND LOWER(team) = LOWER(?)`
		args = append(args, teamFilter)
	}
	if search != "" {
		query += ` AND (LOWER(name) LIKE ? OR LOWER(team) LIKE ? OR LOWER(business_unit) LIKE ?)`
		like := "%" + strings.ToLower(search) + "%"
		args = append(args, like, like, like)
	}
	query += ` ORDER BY name ASC, environment ASC`

	rows, err := s.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	apps := []AppSummary{}
	appIdx := make(map[string]int)
	for rows.Next() {
		var a AppSummary
		var tagsRaw string
		if err := rows.Scan(&a.ID, &a.Name, &a.Environment, &a.Team, &a.Owner, &a.BusinessUnit, &a.Criticality, &tagsRaw, &a.LastSeenAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsRaw), &a.Tags)
		if a.Tags == nil {
			a.Tags = map[string]string{}
		}
		a.Runtimes = []string{}
		a.Platforms = []string{}
		a.VulnCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
		appIdx[a.ID] = len(apps)
		apps = append(apps, a)
	}
	if len(apps) == 0 {
		return apps, nil
	}

	// Batched O(1) SQL rollups across all apps (eliminates 7xN per-app queries at 2,500+ host scale)
	if r, err := s.query(ctx, `
		SELECT app_id, COUNT(DISTINCT host_id) FROM (
			SELECT app_id, host_id FROM processes
			UNION
			SELECT app_id, host_id FROM components
		) ah GROUP BY app_id
	`); err == nil {
		for r.Next() {
			var aid string
			var cnt int
			if r.Scan(&aid, &cnt) == nil {
				if idx, ok := appIdx[aid]; ok {
					apps[idx].HostCount = cnt
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `SELECT app_id, COUNT(*) FROM processes GROUP BY app_id`); err == nil {
		for r.Next() {
			var aid string
			var cnt int
			if r.Scan(&aid, &cnt) == nil {
				if idx, ok := appIdx[aid]; ok {
					apps[idx].ProcessCount = cnt
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `SELECT app_id, COUNT(*) FROM components GROUP BY app_id`); err == nil {
		for r.Next() {
			var aid string
			var cnt int
			if r.Scan(&aid, &cnt) == nil {
				if idx, ok := appIdx[aid]; ok {
					apps[idx].ComponentCount = cnt
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `
		SELECT DISTINCT app_id, CASE WHEN runtime_version != '' THEN runtime || ' ' || runtime_version ELSE runtime END
		FROM processes WHERE runtime != '' ORDER BY 1, 2
	`); err == nil {
		for r.Next() {
			var aid, rt string
			if r.Scan(&aid, &rt) == nil {
				if idx, ok := appIdx[aid]; ok {
					apps[idx].Runtimes = append(apps[idx].Runtimes, rt)
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `
		SELECT DISTINCT ah.app_id, h.platform
		FROM (
			SELECT app_id, host_id FROM processes
			UNION
			SELECT app_id, host_id FROM components
		) ah
		JOIN hosts h ON ah.host_id = h.id
		WHERE h.platform != ''
		ORDER BY 1, 2
	`); err == nil {
		for r.Next() {
			var aid, pl string
			if r.Scan(&aid, &pl) == nil {
				if idx, ok := appIdx[aid]; ok {
					apps[idx].Platforms = append(apps[idx].Platforms, pl)
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `
		SELECT c.app_id, v.severity, COUNT(DISTINCT v.id || '|' || c.purl)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		GROUP BY c.app_id, v.severity
	`); err == nil {
		for r.Next() {
			var aid, sev string
			var cnt int
			if r.Scan(&aid, &sev, &cnt) == nil {
				if idx, ok := appIdx[aid]; ok {
					apps[idx].VulnCounts[sev] = cnt
				}
			}
		}
		r.Close()
	}

	if procs, err := s.queryProcesses(ctx, ""); err == nil {
		for _, p := range procs {
			idx, ok := appIdx[p.AppID]
			if !ok {
				continue
			}
			if p.EOLStatus == "eol" || p.OSEOLStatus == "eol" {
				apps[idx].HasEOL = true
			}
			if p.IsUnmapped {
				apps[idx].HasShadow = true
			}
			if p.ArtifactAgeDays > apps[idx].OldestArtifactDays {
				apps[idx].OldestArtifactDays = p.ArtifactAgeDays
			}
		}
	}

	return apps, nil
}

// GetAppDetail returns complete deep-dive data for one application using targeted indexed queries (zero full-table scans).
func (s *Store) GetAppDetail(ctx context.Context, appID string) (*AppDetailResponse, error) {
	var a AppSummary
	var tagsRaw string
	err := s.queryRow(ctx, `
		SELECT id, name, environment, team, owner, business_unit, criticality, tags_json, last_seen_at
		FROM apps WHERE id = ?
	`, appID).Scan(&a.ID, &a.Name, &a.Environment, &a.Team, &a.Owner, &a.BusinessUnit, &a.Criticality, &tagsRaw, &a.LastSeenAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(tagsRaw), &a.Tags)
	if a.Tags == nil {
		a.Tags = map[string]string{}
	}
	a.Runtimes = []string{}
	a.Platforms = []string{}
	a.VulnCounts = map[string]int{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

	detail := &AppDetailResponse{
		Hosts:           []HostSummary{},
		Processes:       []ProcessView{},
		Components:      []ComponentView{},
		Vulnerabilities: []VulnerabilitySummary{},
		TLSCerts:        []TLSCertView{},
	}

	// 1. Processes for this app only
	if procs, err := s.queryProcesses(ctx, `WHERE p.app_id = ?`, appID); err == nil && procs != nil {
		detail.Processes = procs
	}
	a.ProcessCount = len(detail.Processes)
	rtSeen := map[string]bool{}
	for _, p := range detail.Processes {
		if p.EOLStatus == "eol" || p.OSEOLStatus == "eol" {
			a.HasEOL = true
		}
		if p.IsUnmapped {
			a.HasShadow = true
		}
		if p.ArtifactAgeDays > a.OldestArtifactDays {
			a.OldestArtifactDays = p.ArtifactAgeDays
		}
		if p.Runtime != "" {
			lbl := p.Runtime
			if p.RuntimeVersion != "" {
				lbl += " " + p.RuntimeVersion
			}
			if !rtSeen[lbl] {
				rtSeen[lbl] = true
				a.Runtimes = append(a.Runtimes, lbl)
			}
		}
	}
	sort.Strings(a.Runtimes)

	// 2. Hosts for this app only (targeted subquery, never loads entire fleet)
	detail.Hosts, _ = s.listHostsByAppID(ctx, appID)
	if detail.Hosts == nil {
		detail.Hosts = []HostSummary{}
	}
	a.HostCount = len(detail.Hosts)
	plSeen := map[string]bool{}
	for _, h := range detail.Hosts {
		if h.Platform != "" && !plSeen[h.Platform] {
			plSeen[h.Platform] = true
			a.Platforms = append(a.Platforms, h.Platform)
		}
	}
	sort.Strings(a.Platforms)

	// 3. Components for this app
	if comps, err := s.ListComponentsPaged(ctx, "", "", appID, 2000, 0); err == nil && comps != nil {
		detail.Components = comps
	}
	_ = s.queryRow(ctx, `SELECT COUNT(*) FROM components WHERE app_id = ?`, appID).Scan(&a.ComponentCount)

	// 4. Vulnerabilities & TLS certificates affecting this app
	if vulns, err := s.ListVulnerabilities(ctx, "", "", appID); err == nil && vulns != nil {
		detail.Vulnerabilities = vulns
	}
	if certs, err := s.ListTLSCerts(ctx, appID); err == nil && certs != nil {
		detail.TLSCerts = certs
	}
	if r, err := s.query(ctx, `
		SELECT v.severity, COUNT(DISTINCT v.id || '|' || c.purl)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		WHERE c.app_id = ?
		GROUP BY v.severity
	`, appID); err == nil {
		for r.Next() {
			var sev string
			var cnt int
			if r.Scan(&sev, &cnt) == nil {
				a.VulnCounts[sev] = cnt
			}
		}
		r.Close()
	}

	detail.App = a
	return detail, nil
}

// GetAppSBOM builds a CycloneDX 1.5 JSON SBOM for an application from stored components.
func (s *Store) GetAppSBOM(ctx context.Context, appID string) (*model.CycloneDXBOM, error) {
	var name, env string
	if err := s.queryRow(ctx, `SELECT name, environment FROM apps WHERE id=?`, appID).Scan(&name, &env); err != nil {
		return nil, err
	}
	comps, err := s.ListComponents(ctx, "", "", appID)
	if err != nil {
		return nil, err
	}
	bom := &model.CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: model.CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools:     []model.CycloneDXTool{{Vendor: "Karon", Name: "karon-server", Version: version.Normalized()}},
			Component: &model.CycloneDXComponent{
				Type:    "application",
				Name:    name,
				Version: env,
			},
		},
	}
	for _, c := range comps {
		bom.Components = append(bom.Components, model.CycloneDXComponent{
			BOMRef:   c.PURL,
			Type:     c.Type,
			Name:     c.Name,
			Version:  c.Version,
			PURL:     c.PURL,
			Licenses: model.MakeLicenseChoices(c.License),
			Properties: []model.CycloneDXProperty{
				{Name: "karon:ecosystem", Value: c.Ecosystem},
				{Name: "karon:source_dir", Value: c.SourceDir},
				{Name: "karon:hostname", Value: c.Hostname},
			},
		})
	}
	return bom, nil
}

func (s *Store) queryProcesses(ctx context.Context, whereClause string, args ...any) ([]ProcessView, error) {
	q := `
		SELECT p.id, p.app_id, a.name, a.environment, a.team, a.business_unit, p.host_id, h.hostname, h.platform,
		       TRIM(h.os_name || ' ' || h.os_version), h.os_distro, h.os_version, p.pid, p.user_name, p.name, p.exe,
		       p.cmdline, p.cwd, p.served_dir, p.entrypoint, p.runtime, p.runtime_version,
		       p.runtime_detail, p.framework, p.listening_ports_json, p.listening_bindings_json, p.exposure,
		       p.memory_rss_mb, p.artifact_modified_at, p.is_unmapped, p.git_repo, p.git_commit, p.image_ref, p.image_spec, p.image_signed, p.last_seen_at
		FROM processes p
		JOIN apps a ON p.app_id = a.id
		JOIN hosts h ON p.host_id = h.id
		` + whereClause + `
		ORDER BY p.runtime ASC, p.runtime_version DESC, a.name ASC
	`
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	list := []ProcessView{}
	for rows.Next() {
		var pv ProcessView
		var portsRaw, bindingsRaw string
		var unmappedInt, imgSignedInt int
		if err := rows.Scan(
			&pv.ID, &pv.AppID, &pv.AppName, &pv.Environment, &pv.Team, &pv.BusinessUnit, &pv.HostID, &pv.Hostname, &pv.Platform,
			&pv.OSName, &pv.OSDistro, &pv.OSVersion, &pv.PID, &pv.User, &pv.Name, &pv.Exe, &pv.Cmdline, &pv.Cwd, &pv.ServedDir,
			&pv.Entrypoint, &pv.Runtime, &pv.RuntimeVersion, &pv.RuntimeDetail, &pv.Framework,
			&portsRaw, &bindingsRaw, &pv.Exposure, &pv.MemoryRSSMB, &pv.ArtifactModifiedAt, &unmappedInt,
			&pv.GitRepo, &pv.GitCommit, &pv.ImageRef, &pv.ImageSpec, &imgSignedInt, &pv.LastSeenAt,
		); err != nil {
			return nil, err
		}
		if imgSignedInt == 0 {
			f := false
			pv.ImageSigned = &f
		} else if imgSignedInt == 1 {
			t := true
			pv.ImageSigned = &t
		}
		_ = json.Unmarshal([]byte(portsRaw), &pv.ListeningPorts)
		if pv.ListeningPorts == nil {
			pv.ListeningPorts = []uint32{}
		}
		_ = json.Unmarshal([]byte(bindingsRaw), &pv.ListeningBindings)
		if pv.ListeningBindings == nil {
			pv.ListeningBindings = []string{}
		}
		if pv.Exposure == "" {
			if len(pv.ListeningPorts) > 0 {
				pv.Exposure = "network"
			} else {
				pv.Exposure = "none"
			}
		}
		pv.IsUnmapped = unmappedInt != 0
		if pv.ArtifactModifiedAt != "" {
			if t, err := time.Parse(time.RFC3339, pv.ArtifactModifiedAt); err == nil && now.After(t) {
				pv.ArtifactAgeDays = int(now.Sub(t).Hours() / 24)
			}
		}

		rtEOL := EvaluateRuntimeEOL(pv.Runtime, pv.RuntimeVersion, now)
		pv.EOLStatus = rtEOL.Status
		pv.EOLDate = rtEOL.EOLDate
		pv.LatestCycle = rtEOL.LatestCycle

		osEOL := EvaluateOSEOL(pv.OSDistro, pv.OSVersion, now)
		pv.OSEOLStatus = osEOL.Status
		pv.OSEOLDate = osEOL.EOLDate
		pv.OSLatestCycle = osEOL.LatestCycle

		list = append(list, pv)
	}
	return list, nil
}

// ListRuntimeMatrix groups every running runtime + exact version across the entire org.
func (s *Store) ListRuntimeMatrix(ctx context.Context, runtimeFilter string) ([]RuntimeMatrixRow, error) {
	where := `WHERE p.runtime != ''`
	var args []any
	if runtimeFilter != "" {
		where += ` AND LOWER(p.runtime) = LOWER(?)`
		args = append(args, runtimeFilter)
	}
	procs, err := s.queryProcesses(ctx, where, args...)
	if err != nil {
		return nil, err
	}

	type acc struct {
		row   RuntimeMatrixRow
		apps  map[string]bool
		hosts map[string]bool
	}
	groups := map[string]*acc{}
	var keys []string

	for _, p := range procs {
		key := p.Runtime + "@" + p.RuntimeVersion
		g, ok := groups[key]
		if !ok {
			g = &acc{
				row: RuntimeMatrixRow{
					Runtime:        p.Runtime,
					RuntimeVersion: p.RuntimeVersion,
					EOLStatus:      p.EOLStatus,
					EOLDate:        p.EOLDate,
					LatestCycle:    p.LatestCycle,
				},
				apps:  map[string]bool{},
				hosts: map[string]bool{},
			}
			groups[key] = g
			keys = append(keys, key)
		}
		g.row.InstanceCount++
		g.row.Processes = append(g.row.Processes, p)
		appLabel := p.AppName + " (" + p.Environment + ")"
		if !g.apps[appLabel] {
			g.apps[appLabel] = true
			g.row.Apps = append(g.row.Apps, appLabel)
		}
		g.hosts[p.HostID] = true
	}

	out := []RuntimeMatrixRow{}
	for _, k := range keys {
		g := groups[k]
		g.row.AppCount = len(g.apps)
		g.row.HostCount = len(g.hosts)
		sort.Strings(g.row.Apps)
		out = append(out, g.row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Runtime != out[j].Runtime {
			return out[i].Runtime < out[j].Runtime
		}
		return out[i].RuntimeVersion > out[j].RuntimeVersion
	})
	return out, nil
}

// ListLegacyRadar returns all processes that are EOL (runtime or OS), legacy (>1yr old artifact), or unmapped/shadow.
func (s *Store) ListLegacyRadar(ctx context.Context) ([]ProcessView, error) {
	procs, err := s.queryProcesses(ctx, "")
	if err != nil {
		return nil, err
	}
	flagged := []ProcessView{}
	for _, p := range procs {
		if p.EOLStatus == "eol" || p.EOLStatus == "approaching" ||
			p.OSEOLStatus == "eol" || p.OSEOLStatus == "approaching" ||
			p.IsUnmapped || p.ArtifactAgeDays >= 365 {
			flagged = append(flagged, p)
		}
	}
	sort.Slice(flagged, func(i, j int) bool {
		score := func(p ProcessView) int {
			sc := 0
			if p.IsUnmapped {
				sc += 400
			}
			if p.EOLStatus == "eol" {
				sc += 300
			}
			if p.OSEOLStatus == "eol" {
				sc += 200
			}
			if p.EOLStatus == "approaching" || p.OSEOLStatus == "approaching" {
				sc += 100
			}
			sc += p.ArtifactAgeDays / 30
			return sc
		}
		si, sj := score(flagged[i]), score(flagged[j])
		if si != sj {
			return si > sj
		}
		return flagged[i].AppName < flagged[j].AppName
	})
	return flagged, nil
}

// ExportInventoryCSV writes an executive CSV report of all discovered live runtimes, served folders, EOL status, ages, and CVE/KEV exposure.
func (s *Store) ExportInventoryCSV(ctx context.Context, w io.Writer) error {
	return s.ExportInventoryCSVForAccess(ctx, w, AccessContext{})
}

// ExportInventoryCSVForAccess writes a role/team-scoped executive CSV report.
func (s *Store) ExportInventoryCSVForAccess(ctx context.Context, w io.Writer, acc AccessContext) error {
	procs, err := s.queryProcesses(ctx, "")
	if err != nil {
		return err
	}
	if acc.IsTeamScoped() {
		filtered := make([]ProcessView, 0, len(procs))
		for _, p := range procs {
			if acc.CanAccessTeam(p.Team) {
				filtered = append(filtered, p)
			}
		}
		procs = filtered
	}

	type appRisk struct {
		total int
		crit  int
		kev   int
	}
	riskByApp := map[string]appRisk{}
	if r, err := s.query(ctx, `
		SELECT c.app_id,
		       COUNT(DISTINCT v.id) AS total_cves,
		       COUNT(DISTINCT CASE WHEN UPPER(v.severity) = 'CRITICAL' THEN v.id END) AS crit_cves,
		       COUNT(DISTINCT CASE WHEN v.is_kev = 1 THEN v.id END) AS kev_cves
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		JOIN vulnerabilities v ON cv.vuln_id = v.id
		GROUP BY c.app_id
	`); err == nil {
		for r.Next() {
			var aid string
			var rk appRisk
			if r.Scan(&aid, &rk.total, &rk.crit, &rk.kev) == nil {
				riskByApp[aid] = rk
			}
		}
		r.Close()
	}

	cw := csv.NewWriter(w)
	defer cw.Flush()

	header := []string{
		"App", "Environment", "Team", "Domain", "Hostname", "Platform",
		"OS", "OS EOL Status", "Runtime", "Runtime Version", "Runtime EOL Status",
		"Runtime EOL Date", "Recommended Cycle", "Framework", "Served Folder",
		"Deployed Age (Days)", "Shadow / Unmapped", "Critical CVEs", "CISA KEV CVEs", "Total CVEs", "PID",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, p := range procs {
		rk := riskByApp[p.AppID]
		row := []string{
			sanitizeCSVCell(p.AppName), sanitizeCSVCell(p.Environment), sanitizeCSVCell(p.Team),
			sanitizeCSVCell(p.BusinessUnit), sanitizeCSVCell(p.Hostname), sanitizeCSVCell(p.Platform),
			sanitizeCSVCell(p.OSName), sanitizeCSVCell(p.OSEOLStatus), sanitizeCSVCell(p.Runtime),
			sanitizeCSVCell(p.RuntimeVersion), sanitizeCSVCell(p.EOLStatus),
			sanitizeCSVCell(p.EOLDate), sanitizeCSVCell(p.LatestCycle), sanitizeCSVCell(p.Framework),
			sanitizeCSVCell(p.ServedDir),
			strconv.Itoa(p.ArtifactAgeDays), strconv.FormatBool(p.IsUnmapped),
			strconv.Itoa(rk.crit), strconv.Itoa(rk.kev), strconv.Itoa(rk.total), strconv.Itoa(int(p.PID)),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	return cw.Error()
}

// ListHosts returns all infrastructure nodes using batched O(1) SQL queries.
func (s *Store) ListHosts(ctx context.Context, platformFilter string) ([]HostSummary, error) {
	where := `WHERE 1=1`
	var args []any
	if platformFilter != "" {
		where += ` AND LOWER(platform) = LOWER(?)`
		args = append(args, platformFilter)
	}
	return s.queryHosts(ctx, where, args...)
}

func (s *Store) listHostsByAppID(ctx context.Context, appID string) ([]HostSummary, error) {
	where := `WHERE id IN (SELECT host_id FROM processes WHERE app_id = ? UNION SELECT host_id FROM components WHERE app_id = ?)`
	return s.queryHosts(ctx, where, appID, appID)
}

func (s *Store) queryHosts(ctx context.Context, where string, args ...any) ([]HostSummary, error) {
	q := `SELECT id, hostname, os, os_name, os_version, os_distro, kernel_version, arch, platform,
	             k8s_namespace, k8s_pod, k8s_node, ip_addresses_json, cpus, memory_mb, last_seen_at
	      FROM hosts ` + where + ` ORDER BY platform ASC, hostname ASC`

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	hosts := []HostSummary{}
	hostIdx := make(map[string]int)
	for rows.Next() {
		var h HostSummary
		var ipsRaw string
		if err := rows.Scan(&h.ID, &h.Hostname, &h.OS, &h.OSName, &h.OSVersion, &h.OSDistro,
			&h.KernelVersion, &h.Arch, &h.Platform, &h.K8sNamespace, &h.K8sPod, &h.K8sNode,
			&ipsRaw, &h.CPUs, &h.MemoryMB, &h.LastSeenAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ipsRaw), &h.IPAddresses)
		if h.IPAddresses == nil {
			h.IPAddresses = []string{}
		}
		h.Runtimes = []string{}
		osEOL := EvaluateOSEOL(h.OSDistro, h.OSVersion, now)
		h.OSEOLStatus = osEOL.Status
		h.OSEOLDate = osEOL.EOLDate
		h.OSLatestCycle = osEOL.LatestCycle
		hostIdx[h.ID] = len(hosts)
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 {
		return hosts, nil
	}

	// Batched rollups across hosts (eliminates 4xN per-host queries)
	if r, err := s.query(ctx, `SELECT host_id, COUNT(DISTINCT app_id), COUNT(*) FROM processes GROUP BY host_id`); err == nil {
		for r.Next() {
			var hid string
			var appCnt, procCnt int
			if r.Scan(&hid, &appCnt, &procCnt) == nil {
				if idx, ok := hostIdx[hid]; ok {
					hosts[idx].AppCount = appCnt
					hosts[idx].ProcessCount = procCnt
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `
		SELECT c.host_id, COUNT(DISTINCT cv.vuln_id || '|' || c.purl)
		FROM components c
		JOIN component_vulnerabilities cv ON c.purl = cv.purl AND c.purl != ''
		GROUP BY c.host_id
	`); err == nil {
		for r.Next() {
			var hid string
			var cnt int
			if r.Scan(&hid, &cnt) == nil {
				if idx, ok := hostIdx[hid]; ok {
					hosts[idx].VulnCount = cnt
				}
			}
		}
		r.Close()
	}

	if r, err := s.query(ctx, `
		SELECT DISTINCT host_id, CASE WHEN runtime_version != '' THEN runtime || ' ' || runtime_version ELSE runtime END
		FROM processes WHERE runtime != '' ORDER BY 1, 2
	`); err == nil {
		for r.Next() {
			var hid, rt string
			if r.Scan(&hid, &rt) == nil {
				if idx, ok := hostIdx[hid]; ok {
					hosts[idx].Runtimes = append(hosts[idx].Runtimes, rt)
				}
			}
		}
		r.Close()
	}

	return hosts, nil
}

// ListComponents searches libraries, OS packages, and runtimes across the entire org (default 500 limit).
func (s *Store) ListComponents(ctx context.Context, search, ecosystem, appID string) ([]ComponentView, error) {
	return s.ListComponentsPaged(ctx, search, ecosystem, appID, 500, 0)
}

// ListComponentsPaged supports server-side pagination (?limit=&offset=) for large enterprise fleets.
func (s *Store) ListComponentsPaged(ctx context.Context, search, ecosystem, appID string, limit, offset int) ([]ComponentView, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	if offset < 0 {
		offset = 0
	}

	q := `
		SELECT c.id, c.app_id, a.name, a.environment, c.host_id, h.hostname,
		       c.type, c.name, c.version, c.purl, c.ecosystem, c.source_dir, c.scanner,
		       c.license_id, c.license_risk, c.loaded_in_memory,
		       (SELECT COUNT(*) FROM component_vulnerabilities cv WHERE cv.purl = c.purl AND c.purl != '') AS vuln_count,
		       COALESCE((SELECT v.severity FROM component_vulnerabilities cv
		                 JOIN vulnerabilities v ON cv.vuln_id = v.id
		                 WHERE cv.purl = c.purl AND c.purl != ''
		                 ORDER BY CASE v.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END
		                 LIMIT 1), '') AS max_sev
		FROM components c
		JOIN apps a ON c.app_id = a.id
		JOIN hosts h ON c.host_id = h.id
		WHERE 1=1
	`
	var args []any
	if search != "" {
		q += ` AND (LOWER(c.name) LIKE ? OR LOWER(c.purl) LIKE ? OR LOWER(c.source_dir) LIKE ? OR LOWER(c.license_id) LIKE ?)`
		like := "%" + strings.ToLower(search) + "%"
		args = append(args, like, like, like, like)
	}
	if ecosystem != "" {
		q += ` AND LOWER(c.ecosystem) = LOWER(?)`
		args = append(args, ecosystem)
	}
	if appID != "" {
		q += ` AND c.app_id = ?`
		args = append(args, appID)
	}
	q += ` ORDER BY vuln_count DESC, c.name ASC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	comps := []ComponentView{}
	for rows.Next() {
		var cv ComponentView
		var loadedInt int
		if err := rows.Scan(&cv.ID, &cv.AppID, &cv.AppName, &cv.Environment, &cv.HostID, &cv.Hostname,
			&cv.Type, &cv.Name, &cv.Version, &cv.PURL, &cv.Ecosystem, &cv.SourceDir, &cv.Scanner,
			&cv.License, &cv.LicenseRisk, &loadedInt,
			&cv.VulnCount, &cv.MaxSeverity); err != nil {
			return nil, err
		}
		cv.LoadedInMemory = loadedInt != 0
		comps = append(comps, cv)
	}
	return comps, nil
}

// ListVulnerabilities joins open CVE data with live deployed components to compute full org blast radius,
// CISA KEV status, FIRST.org EPSS probability, and network/internet reachability.
func (s *Store) ListVulnerabilities(ctx context.Context, severityFilter, search, appID string) ([]VulnerabilitySummary, error) {
	// Preload highest network exposure per (app_id, host_id) in one O(1) query
	exposureMap := map[string]string{}
	if er, err := s.query(ctx, `SELECT app_id, host_id, exposure, listening_ports_json FROM processes`); err == nil {
		for er.Next() {
			var aid, hid, exp, portsRaw string
			if er.Scan(&aid, &hid, &exp, &portsRaw) == nil {
				if exp == "" && portsRaw != "" && portsRaw != "[]" {
					exp = "network"
				}
				k := aid + "|" + hid
				if exposureTierRank(exp) > exposureTierRank(exposureMap[k]) {
					exposureMap[k] = exp
				}
			}
		}
		er.Close()
	}

	q := `
		SELECT v.id, v.aliases_json, v.severity, v.cvss_score, v.summary, v.details,
		       v.references_json, v.published_at, v.source, v.is_kev, v.epss_score, v.epss_percentile,
		       c.app_id, a.name, a.environment, a.team, a.tags_json, c.host_id, h.hostname, h.platform,
		       c.name, c.version, cv.fixed_version, c.ecosystem, c.source_dir, c.purl, c.loaded_in_memory
		FROM vulnerabilities v
		JOIN component_vulnerabilities cv ON v.id = cv.vuln_id
		JOIN components c ON c.purl = cv.purl AND c.purl != ''
		JOIN apps a ON c.app_id = a.id
		JOIN hosts h ON c.host_id = h.id
		WHERE 1=1
	`
	var args []any
	if severityFilter != "" {
		if strings.EqualFold(severityFilter, "KEV") {
			q += ` AND v.is_kev = 1`
		} else if strings.EqualFold(severityFilter, "EXPLOITABLE") {
			q += ` AND (v.is_kev = 1 OR v.epss_score >= 0.10)`
		} else if strings.EqualFold(severityFilter, "LOADED") {
			q += ` AND c.loaded_in_memory = 1`
		} else {
			q += ` AND UPPER(v.severity) = UPPER(?)`
			args = append(args, severityFilter)
		}
	}
	if appID != "" {
		q += ` AND c.app_id = ?`
		args = append(args, appID)
	}
	if search != "" {
		q += ` AND (LOWER(v.id) LIKE ? OR LOWER(v.aliases_json) LIKE ? OR LOWER(v.summary) LIKE ? OR LOWER(c.name) LIKE ? OR LOWER(a.name) LIKE ?)`
		like := "%" + strings.ToLower(search) + "%"
		args = append(args, like, like, like, like, like)
	}
	q += ` ORDER BY v.is_kev DESC, v.epss_score DESC, CASE v.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, v.cvss_score DESC, v.id ASC`

	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type acc struct {
		v       VulnerabilitySummary
		apps    map[string]bool
		hosts   map[string]bool
		seenTgt map[string]bool
	}
	byID := map[string]*acc{}
	var order []string

	for rows.Next() {
		var (
			id, aliasesRaw, sev, summary, details, refsRaw, pubAt, src, tagsRaw string
			isKEVInt, loadedInt                                                 int
			score, epssScore, epssPct                                           float64
			t                                                                   VulnImpactTarget
		)
		if err := rows.Scan(&id, &aliasesRaw, &sev, &score, &summary, &details, &refsRaw, &pubAt, &src, &isKEVInt, &epssScore, &epssPct,
			&t.AppID, &t.AppName, &t.Environment, &t.Team, &tagsRaw, &t.HostID, &t.Hostname, &t.Platform,
			&t.PackageName, &t.InstalledVersion, &t.FixedVersion, &t.Ecosystem, &t.SourceDir, &t.PURL, &loadedInt); err != nil {
			return nil, err
		}
		t.LoadedInMemory = loadedInt != 0

		// Determine exposure for this target (internet-facing tag or public bind -> internet-exposed)
		exp := exposureMap[t.AppID+"|"+t.HostID]
		if strings.Contains(strings.ToLower(tagsRaw), `"internet-facing":"true"`) ||
			strings.Contains(strings.ToLower(tagsRaw), `"internet-facing": "true"`) {
			exp = "internet"
		}
		if exp == "" {
			exp = "local-only"
		}
		t.Exposure = normalizeReachabilityLabel(exp)

		g, ok := byID[id]
		if !ok {
			aliases := []string{}
			refs := []string{}
			_ = json.Unmarshal([]byte(aliasesRaw), &aliases)
			_ = json.Unmarshal([]byte(refsRaw), &refs)
			if aliases == nil {
				aliases = []string{}
			}
			if refs == nil {
				refs = []string{}
			}
			isKEV := isKEVInt != 0 || s.kev.IsKEV(id, aliases)
			if epssScore == 0 {
				if base, ok := s.epss.Baseline(id); ok {
					epssScore, epssPct = base.Score, base.Percentile
				}
			}
			g = &acc{
				v: VulnerabilitySummary{
					ID:             id,
					Aliases:        aliases,
					Severity:       sev,
					CVSSScore:      score,
					Summary:        summary,
					Details:        details,
					References:     refs,
					PublishedAt:    pubAt,
					Source:         src,
					IsKEV:          isKEV,
					EPSSScore:      epssScore,
					EPSSPercentile: epssPct,
					Reachability:   t.Exposure,
					BlastRadius:    []VulnImpactTarget{},
				},
				apps:    map[string]bool{},
				hosts:   map[string]bool{},
				seenTgt: map[string]bool{},
			}
			byID[id] = g
			order = append(order, id)
		}
		if exposureTierRank(t.Exposure) > exposureTierRank(g.v.Reachability) {
			g.v.Reachability = t.Exposure
		}
		if t.LoadedInMemory {
			g.v.ConfirmedLoaded = true
		}
		g.apps[t.AppID] = true
		g.hosts[t.HostID] = true
		tk := t.AppID + "|" + t.HostID + "|" + t.PURL + "|" + t.SourceDir
		if !g.seenTgt[tk] {
			g.seenTgt[tk] = true
			g.v.BlastRadius = append(g.v.BlastRadius, t)
		}
	}

	activeVEX, _ := s.ActiveVEXMap(ctx)
	out := []VulnerabilitySummary{}
	for _, id := range order {
		g := byID[id]
		g.v.AffectedApps = len(g.apps)
		g.v.AffectedHosts = len(g.hosts)
		if len(g.v.BlastRadius) > 0 && len(activeVEX) > 0 {
			suppressedTargets := 0
			var firstVEX *VEXStatement
			for i := range g.v.BlastRadius {
				if st, ok := activeVEX[id+"|"+g.v.BlastRadius[i].AppID]; ok {
					g.v.BlastRadius[i].VEXStatus = st.Status
					if st.IsSuppressing() {
						suppressedTargets++
					}
					if firstVEX == nil {
						cp := st
						firstVEX = &cp
					}
				}
			}
			if firstVEX != nil {
				g.v.VEXStatus = firstVEX.Status
				g.v.VEXJustification = firstVEX.Justification
				g.v.VEXExpiresAt = firstVEX.ExpiresAt
			}
			if suppressedTargets == len(g.v.BlastRadius) {
				g.v.IsSuppressed = true
			}
		}
		out = append(out, g.v)
	}
	return out, nil
}

func normalizeReachabilityLabel(exp string) string {
	switch exp {
	case "internet", "internet-exposed":
		return "internet-exposed"
	case "network", "network-exposed":
		return "network-exposed"
	default:
		return "local-only"
	}
}

func exposureTierRank(e string) int {
	switch e {
	case "internet", "internet-exposed":
		return 3
	case "network", "network-exposed":
		return 2
	case "loopback", "local-only":
		return 1
	default:
		return 0
	}
}

// DistinctQueryComponent represents a unique package coordinate to check against CVE databases.
type DistinctQueryComponent struct {
	Type      string
	PURL      string
	Ecosystem string
	Name      string
	Version   string
}

// ListUniqueQueryableComponents returns distinct components with PURLs for CVE enrichment.
func (s *Store) ListUniqueQueryableComponents(ctx context.Context) ([]DistinctQueryComponent, error) {
	rows, err := s.query(ctx, `
		SELECT DISTINCT type, purl, ecosystem, name, version
		FROM components
		WHERE purl != '' AND type IN ('library', 'framework', 'operating-system')
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []DistinctQueryComponent
	for rows.Next() {
		var c DistinctQueryComponent
		if err := rows.Scan(&c.Type, &c.PURL, &c.Ecosystem, &c.Name, &c.Version); err == nil {
			list = append(list, c)
		}
	}
	return list, nil
}

// ListFreshVulnerabilityIDs returns a lookup map from both primary vulnerability IDs and aliases
// to their canonical stored primary ID for entries updated within maxAge, avoiding redundant OSV HTTP fetches.
func (s *Store) ListFreshVulnerabilityIDs(ctx context.Context, maxAge time.Duration) (map[string]string, error) {
	cutoff := time.Now().UTC().Add(-maxAge).Format(time.RFC3339)
	rows, err := s.query(ctx, `SELECT id, aliases_json FROM vulnerabilities WHERE updated_at >= ?`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var id, aliasesRaw string
		if rows.Scan(&id, &aliasesRaw) == nil {
			out[id] = id
			var aliases []string
			if json.Unmarshal([]byte(aliasesRaw), &aliases) == nil {
				for _, a := range aliases {
					if a != "" {
						out[a] = id
					}
				}
			}
		}
	}
	return out, nil
}

// LinkComponentVulnerability links an already-cached vulnerability ID to a component PURL without re-fetching details.
func (s *Store) LinkComponentVulnerability(ctx context.Context, comp DistinctQueryComponent, vulnID string) error {
	_, err := s.exec(ctx, `
		INSERT INTO component_vulnerabilities (purl, ecosystem, package_name, installed_version, vuln_id, fixed_version)
		VALUES (?, ?, ?, ?, ?, '')
		ON CONFLICT(purl, vuln_id) DO NOTHING
	`, comp.PURL, comp.Ecosystem, comp.Name, comp.Version, vulnID)
	return err
}

// UpsertVulnerability stores a vulnerability (auto-tagging CISA KEV & baseline EPSS) and links it to a component PURL.
func (s *Store) UpsertVulnerability(ctx context.Context, v model.VulnerabilityRecord) error {
	aliasesJSON, _ := json.Marshal(v.Aliases)
	refsJSON, _ := json.Marshal(v.References)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	isKEVInt := 0
	if v.IsKEV || s.kev.IsKEV(v.ID, v.Aliases) {
		isKEVInt = 1
	}
	epssScore, epssPct := v.EPSSScore, v.EPSSPercentile
	if epssScore == 0 {
		if base, ok := s.epss.Baseline(v.ID); ok {
			epssScore, epssPct = base.Score, base.Percentile
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = s.txExec(ctx, tx, `
		INSERT INTO vulnerabilities (id, aliases_json, severity, cvss_score, summary, details, references_json, published_at, source, is_kev, epss_score, epss_percentile, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			aliases_json=excluded.aliases_json, severity=excluded.severity, cvss_score=excluded.cvss_score,
			summary=excluded.summary, details=excluded.details, references_json=excluded.references_json,
			published_at=excluded.published_at, source=excluded.source,
			is_kev=CASE WHEN excluded.is_kev > vulnerabilities.is_kev THEN excluded.is_kev ELSE vulnerabilities.is_kev END,
			epss_score=CASE WHEN excluded.epss_score > 0 THEN excluded.epss_score ELSE vulnerabilities.epss_score END,
			epss_percentile=CASE WHEN excluded.epss_percentile > 0 THEN excluded.epss_percentile ELSE vulnerabilities.epss_percentile END,
			updated_at=excluded.updated_at
	`, v.ID, string(aliasesJSON), v.Severity, v.CVSSScore, v.Summary, v.Details, string(refsJSON), v.PublishedAt, v.Source, isKEVInt, epssScore, epssPct, nowStr)
	if err != nil {
		return err
	}

	_, err = s.txExec(ctx, tx, `
		INSERT INTO component_vulnerabilities (purl, ecosystem, package_name, installed_version, vuln_id, fixed_version)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(purl, vuln_id) DO UPDATE SET fixed_version=COALESCE(NULLIF(excluded.fixed_version, ''), component_vulnerabilities.fixed_version)
	`, v.PURL, v.Ecosystem, v.PackageName, v.InstalledVersion, v.ID, v.FixedVersion)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// RefreshKEVFlags updates stored is_kev flags in SQLite after a CISA KEV catalog refresh.
func (s *Store) RefreshKEVFlags(ctx context.Context) error {
	rows, err := s.query(ctx, `SELECT id, aliases_json FROM vulnerabilities WHERE is_kev = 0`)
	if err != nil {
		return err
	}
	var toMark []string
	for rows.Next() {
		var id, aliasesRaw string
		if rows.Scan(&id, &aliasesRaw) == nil {
			var aliases []string
			_ = json.Unmarshal([]byte(aliasesRaw), &aliases)
			if s.kev.IsKEV(id, aliases) {
				toMark = append(toMark, id)
			}
		}
	}
	rows.Close()
	for _, id := range toMark {
		_, _ = s.exec(ctx, `UPDATE vulnerabilities SET is_kev = 1 WHERE id = ?`, id)
	}
	return nil
}

// PruneResult reports counts removed by PruneStaleData.
type PruneResult struct {
	PrunedHosts     int64
	PrunedSnapshots int64
	PrunedApps      int64
}

// PruneStaleData removes expired ephemeral container pods, decommissioned hosts, orphaned apps,
// and old snapshot history while always retaining the latest snapshot per (app_id, host_id).
func (s *Store) PruneStaleData(ctx context.Context, hostTTL, podTTL, snapshotRetention time.Duration) (PruneResult, error) {
	var res PruneResult
	now := time.Now().UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	// 1. Prune expired ephemeral container/K8s pods
	if podTTL > 0 {
		podCutoff := now.Add(-podTTL).Format(time.RFC3339)
		if r, err := s.txExec(ctx, tx, `
			DELETE FROM processes WHERE host_id IN (
				SELECT id FROM hosts WHERE platform IN ('kubernetes', 'docker') AND last_seen_at < ?
			)
		`, podCutoff); err != nil {
			return res, err
		} else {
			_ = r
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM components WHERE host_id IN (
				SELECT id FROM hosts WHERE platform IN ('kubernetes', 'docker') AND last_seen_at < ?
			)
		`, podCutoff); err != nil {
			return res, err
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM tls_certs WHERE host_id IN (
				SELECT id FROM hosts WHERE platform IN ('kubernetes', 'docker') AND last_seen_at < ?
			)
		`, podCutoff); err != nil {
			return res, err
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM service_edges WHERE source_host_id IN (
				SELECT id FROM hosts WHERE platform IN ('kubernetes', 'docker') AND last_seen_at < ?
			)
		`, podCutoff); err != nil {
			return res, err
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM security_findings WHERE host_id IN (
				SELECT id FROM hosts WHERE platform IN ('kubernetes', 'docker') AND last_seen_at < ?
			)
		`, podCutoff); err != nil {
			return res, err
		}
		if r, err := s.txExec(ctx, tx, `
			DELETE FROM hosts WHERE platform IN ('kubernetes', 'docker') AND last_seen_at < ?
		`, podCutoff); err != nil {
			return res, err
		} else if n, _ := r.RowsAffected(); n > 0 {
			res.PrunedHosts += n
		}
	}

	// 2. Prune stale non-container hosts beyond hostTTL
	if hostTTL > 0 {
		hostCutoff := now.Add(-hostTTL).Format(time.RFC3339)
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM processes WHERE host_id IN (SELECT id FROM hosts WHERE last_seen_at < ?)
		`, hostCutoff); err != nil {
			return res, err
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM components WHERE host_id IN (SELECT id FROM hosts WHERE last_seen_at < ?)
		`, hostCutoff); err != nil {
			return res, err
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM tls_certs WHERE host_id IN (SELECT id FROM hosts WHERE last_seen_at < ?)
		`, hostCutoff); err != nil {
			return res, err
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM service_edges WHERE source_host_id IN (SELECT id FROM hosts WHERE last_seen_at < ?)
		`, hostCutoff); err != nil {
			return res, err
		}
		if _, err := s.txExec(ctx, tx, `
			DELETE FROM security_findings WHERE host_id IN (SELECT id FROM hosts WHERE last_seen_at < ?)
		`, hostCutoff); err != nil {
			return res, err
		}
		if r, err := s.txExec(ctx, tx, `DELETE FROM hosts WHERE last_seen_at < ?`, hostCutoff); err != nil {
			return res, err
		} else if n, _ := r.RowsAffected(); n > 0 {
			res.PrunedHosts += n
		}
	}

	// 2b. Bound change_events history so multi-year fleet deployments never grow unbounded
	if snapshotRetention > 0 {
		evRetention := snapshotRetention
		if evRetention < 30*24*time.Hour {
			evRetention = 30 * 24 * time.Hour
		}
		evCutoff := now.Add(-evRetention).Format(time.RFC3339)
		_, _ = s.txExec(ctx, tx, `DELETE FROM change_events WHERE occurred_at < ?`, evCutoff)
	}

	// 3. Remove orphaned apps with zero remaining processes and components
	if res.PrunedHosts > 0 {
		if r, err := s.txExec(ctx, tx, `
			DELETE FROM apps
			WHERE id NOT IN (SELECT DISTINCT app_id FROM processes)
			  AND id NOT IN (SELECT DISTINCT app_id FROM components)
		`); err != nil {
			return res, err
		} else if n, _ := r.RowsAffected(); n > 0 {
			res.PrunedApps = n
		}
	}

	// 4. Prune old snapshot history beyond retention (always keeping latest snapshot per app_id+host_id)
	if snapshotRetention > 0 {
		snapCutoff := now.Add(-snapshotRetention).Format(time.RFC3339)
		if r, err := s.txExec(ctx, tx, `
			DELETE FROM snapshots
			WHERE collected_at < ?
			  AND id NOT IN (SELECT MAX(id) FROM snapshots GROUP BY app_id, host_id)
		`, snapCutoff); err != nil {
			return res, err
		} else if n, _ := r.RowsAffected(); n > 0 {
			res.PrunedSnapshots = n
		}
	}

	if err := tx.Commit(); err != nil {
		return res, err
	}
	if s.dialect == dialectSQLite && (res.PrunedSnapshots > 0 || res.PrunedHosts > 0) {
		_, _ = s.exec(ctx, `PRAGMA incremental_vacuum(200)`)
	}
	return res, nil
}
