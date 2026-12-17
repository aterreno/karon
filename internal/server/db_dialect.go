package server

import (
	"strconv"
	"strings"
)

type dbDialect string

const (
	dialectSQLite   dbDialect = "sqlite"
	dialectPostgres dbDialect = "postgres"
)

func isPostgresDSN(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	return strings.HasPrefix(lower, "postgres://") ||
		strings.HasPrefix(lower, "postgresql://") ||
		(strings.Contains(lower, "host=") && strings.Contains(lower, "dbname="))
}

// rebindSQL converts SQLite-style '?' positional placeholders into PostgreSQL '$1, $2, ...'
// placeholders while ignoring '?' characters inside single-quoted string literals.
func rebindSQL(dialect dbDialect, query string) string {
	if dialect != dialectPostgres || !strings.ContainsRune(query, '?') {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	inSingleQuote := false
	paramIdx := 1
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			b.WriteByte(ch)
			if inSingleQuote && i+1 < len(query) && query[i+1] == '\'' {
				b.WriteByte(query[i+1])
				i++
				continue
			}
			inSingleQuote = !inSingleQuote
			continue
		}
		if ch == '?' && !inSingleQuote {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(paramIdx))
			paramIdx++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// schemaStatements returns dialect-appropriate DDL statements for SQLite and PostgreSQL.
func schemaStatements(dialect dbDialect) []string {
	autoPK := "INTEGER PRIMARY KEY AUTOINCREMENT"
	bigInt := "INTEGER"
	floatType := "REAL"
	if dialect == dialectPostgres {
		autoPK = "BIGSERIAL PRIMARY KEY"
		bigInt = "BIGINT"
		floatType = "DOUBLE PRECISION"
	}

	return []string{
		`CREATE TABLE IF NOT EXISTS apps (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			environment TEXT NOT NULL,
			team TEXT NOT NULL DEFAULT '',
			owner TEXT NOT NULL DEFAULT '',
			business_unit TEXT NOT NULL DEFAULT '',
			criticality TEXT NOT NULL DEFAULT 'tier-2',
			tags_json TEXT NOT NULL DEFAULT '{}',
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			os TEXT NOT NULL DEFAULT '',
			os_name TEXT NOT NULL DEFAULT '',
			os_version TEXT NOT NULL DEFAULT '',
			os_distro TEXT NOT NULL DEFAULT '',
			kernel_version TEXT NOT NULL DEFAULT '',
			arch TEXT NOT NULL DEFAULT '',
			platform TEXT NOT NULL DEFAULT '',
			container_id TEXT NOT NULL DEFAULT '',
			k8s_namespace TEXT NOT NULL DEFAULT '',
			k8s_pod TEXT NOT NULL DEFAULT '',
			k8s_node TEXT NOT NULL DEFAULT '',
			ip_addresses_json TEXT NOT NULL DEFAULT '[]',
			cpus INTEGER NOT NULL DEFAULT 0,
			memory_mb ` + bigInt + ` NOT NULL DEFAULT 0,
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS snapshots (
			id ` + autoPK + `,
			agent_id TEXT NOT NULL,
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			collected_at TEXT NOT NULL,
			syft_available INTEGER NOT NULL DEFAULT 0,
			syft_version TEXT NOT NULL DEFAULT '',
			duration_ms ` + bigInt + ` NOT NULL DEFAULT 0,
			raw_sbom_json TEXT NOT NULL DEFAULT '{}',
			sbom_sha256 TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS processes (
			id ` + autoPK + `,
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			pid INTEGER NOT NULL,
			ppid INTEGER NOT NULL DEFAULT 0,
			user_name TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			exe TEXT NOT NULL DEFAULT '',
			cmdline TEXT NOT NULL DEFAULT '',
			cwd TEXT NOT NULL DEFAULT '',
			served_dir TEXT NOT NULL DEFAULT '',
			entrypoint TEXT NOT NULL DEFAULT '',
			runtime TEXT NOT NULL DEFAULT '',
			runtime_version TEXT NOT NULL DEFAULT '',
			runtime_detail TEXT NOT NULL DEFAULT '',
			framework TEXT NOT NULL DEFAULT '',
			listening_ports_json TEXT NOT NULL DEFAULT '[]',
			listening_bindings_json TEXT NOT NULL DEFAULT '[]',
			exposure TEXT NOT NULL DEFAULT '',
			memory_rss_mb ` + floatType + ` NOT NULL DEFAULT 0,
			started_at TEXT NOT NULL DEFAULT '',
			artifact_modified_at TEXT NOT NULL DEFAULT '',
			is_unmapped INTEGER NOT NULL DEFAULT 0,
			git_repo TEXT NOT NULL DEFAULT '',
			git_commit TEXT NOT NULL DEFAULT '',
			image_ref TEXT NOT NULL DEFAULT '',
			image_spec TEXT NOT NULL DEFAULT '',
			image_signed INTEGER NOT NULL DEFAULT -1,
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS components (
			id ` + autoPK + `,
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			type TEXT NOT NULL DEFAULT 'library',
			group_name TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			version TEXT NOT NULL,
			purl TEXT NOT NULL DEFAULT '',
			ecosystem TEXT NOT NULL DEFAULT '',
			source_dir TEXT NOT NULL DEFAULT '',
			scanner TEXT NOT NULL DEFAULT '',
			license_id TEXT NOT NULL DEFAULT '',
			license_risk TEXT NOT NULL DEFAULT 'unknown',
			loaded_in_memory INTEGER NOT NULL DEFAULT 0,
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS vulnerabilities (
			id TEXT PRIMARY KEY,
			aliases_json TEXT NOT NULL DEFAULT '[]',
			severity TEXT NOT NULL DEFAULT 'UNKNOWN',
			cvss_score ` + floatType + ` NOT NULL DEFAULT 0,
			summary TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '',
			references_json TEXT NOT NULL DEFAULT '[]',
			published_at TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'osv.dev',
			is_kev INTEGER NOT NULL DEFAULT 0,
			epss_score ` + floatType + ` NOT NULL DEFAULT 0,
			epss_percentile ` + floatType + ` NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS tls_certs (
			id ` + autoPK + `,
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			port INTEGER NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT '',
			subject_cn TEXT NOT NULL DEFAULT '',
			issuer TEXT NOT NULL DEFAULT '',
			not_before TEXT NOT NULL DEFAULT '',
			not_after TEXT NOT NULL DEFAULT '',
			days_until_expiry INTEGER NOT NULL DEFAULT 0,
			is_expired INTEGER NOT NULL DEFAULT 0,
			is_self_signed INTEGER NOT NULL DEFAULT 0,
			signature_algo TEXT NOT NULL DEFAULT '',
			weak_algo INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'valid',
			process_name TEXT NOT NULL DEFAULT '',
			served_dir TEXT NOT NULL DEFAULT '',
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS change_events (
			id ` + autoPK + `,
			occurred_at TEXT NOT NULL,
			app_id TEXT NOT NULL,
			app_name TEXT NOT NULL DEFAULT '',
			host_id TEXT NOT NULL,
			hostname TEXT NOT NULL DEFAULT '',
			event_type TEXT NOT NULL,
			severity TEXT NOT NULL DEFAULT 'info',
			summary TEXT NOT NULL,
			details TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS component_vulnerabilities (
			purl TEXT NOT NULL,
			ecosystem TEXT NOT NULL DEFAULT '',
			package_name TEXT NOT NULL DEFAULT '',
			installed_version TEXT NOT NULL DEFAULT '',
			vuln_id TEXT NOT NULL,
			fixed_version TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (purl, vuln_id)
		)`,
		`CREATE TABLE IF NOT EXISTS daily_metrics (
			metric_date TEXT PRIMARY KEY,
			total_apps INTEGER NOT NULL DEFAULT 0,
			total_hosts INTEGER NOT NULL DEFAULT 0,
			total_processes INTEGER NOT NULL DEFAULT 0,
			eol_processes INTEGER NOT NULL DEFAULT 0,
			eol_hosts INTEGER NOT NULL DEFAULT 0,
			shadow_processes INTEGER NOT NULL DEFAULT 0,
			unique_cves INTEGER NOT NULL DEFAULT 0,
			kev_count INTEGER NOT NULL DEFAULT 0,
			exploitable_cves INTEGER NOT NULL DEFAULT 0,
			expired_certs INTEGER NOT NULL DEFAULT 0,
			expiring_certs INTEGER NOT NULL DEFAULT 0,
			high_risk_licenses INTEGER NOT NULL DEFAULT 0,
			avg_hygiene_score INTEGER NOT NULL DEFAULT 100
		)`,
		`CREATE TABLE IF NOT EXISTS service_edges (
			id ` + autoPK + `,
			source_app_id TEXT NOT NULL,
			source_host_id TEXT NOT NULL,
			target_app_id TEXT NOT NULL DEFAULT '',
			target_ip TEXT NOT NULL DEFAULT '',
			target_host TEXT NOT NULL DEFAULT '',
			target_port INTEGER NOT NULL DEFAULT 0,
			protocol TEXT NOT NULL DEFAULT 'tcp',
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS security_findings (
			id ` + autoPK + `,
			app_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			check_id TEXT NOT NULL,
			severity TEXT NOT NULL,
			title TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			remediation TEXT NOT NULL DEFAULT '',
			pid INTEGER NOT NULL DEFAULT 0,
			process_name TEXT NOT NULL DEFAULT '',
			served_dir TEXT NOT NULL DEFAULT '',
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS vex_statements (
			id ` + autoPK + `,
			cve_id TEXT NOT NULL,
			app_id TEXT NOT NULL,
			status TEXT NOT NULL,
			justification TEXT NOT NULL DEFAULT '',
			impact_statement TEXT NOT NULL DEFAULT '',
			author TEXT NOT NULL DEFAULT '',
			expires_at TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(cve_id, app_id)
		)`,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS agents (
			agent_id TEXT PRIMARY KEY,
			host_id TEXT NOT NULL DEFAULT '',
			hostname TEXT NOT NULL DEFAULT '',
			app_id TEXT NOT NULL DEFAULT '',
			agent_version TEXT NOT NULL DEFAULT '',
			platform TEXT NOT NULL DEFAULT '',
			os_name TEXT NOT NULL DEFAULT '',
			syft_available INTEGER NOT NULL DEFAULT 0,
			syft_version TEXT NOT NULL DEFAULT '',
			last_duration_ms ` + bigInt + ` NOT NULL DEFAULT 0,
			mtls_cn TEXT NOT NULL DEFAULT '',
			mtls_cert_not_after TEXT NOT NULL DEFAULT '',
			snapshot_count ` + bigInt + ` NOT NULL DEFAULT 1,
			first_seen_at TEXT NOT NULL,
			last_seen_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS enrollment_tokens (
			token_hash TEXT PRIMARY KEY,
			label TEXT NOT NULL DEFAULT '',
			app_name TEXT NOT NULL DEFAULT '',
			environment TEXT NOT NULL DEFAULT 'prod',
			team TEXT NOT NULL DEFAULT '',
			max_uses INTEGER NOT NULL DEFAULT 1,
			used_count INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0,
			created_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS federation_enclaves (
			enclave_id TEXT PRIMARY KEY,
			region TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			apps_count INTEGER NOT NULL DEFAULT 0,
			hosts_count INTEGER NOT NULL DEFAULT 0,
			processes_count INTEGER NOT NULL DEFAULT 0,
			kev_count INTEGER NOT NULL DEFAULT 0,
			critical_cves INTEGER NOT NULL DEFAULT 0,
			eol_processes INTEGER NOT NULL DEFAULT 0,
			payload_sha256 TEXT NOT NULL DEFAULT '',
			last_rollup_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS scim_users (
			id TEXT PRIMARY KEY,
			user_name TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL DEFAULT '',
			display_name TEXT NOT NULL DEFAULT '',
			active INTEGER NOT NULL DEFAULT 1,
			external_id TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS scim_groups (
			id TEXT PRIMARY KEY,
			display_name TEXT NOT NULL UNIQUE,
			karon_role TEXT NOT NULL DEFAULT 'security_auditor',
			karon_team TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS scim_group_members (
			group_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			PRIMARY KEY(group_id, user_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_app_host ON processes(app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_runtime ON processes(runtime, runtime_version)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_host ON processes(host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_app_host ON components(app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_host ON components(host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_purl ON components(purl)`,
		`CREATE INDEX IF NOT EXISTS idx_components_name ON components(name)`,
		`CREATE INDEX IF NOT EXISTS idx_components_license_risk ON components(license_risk)`,
		`CREATE INDEX IF NOT EXISTS idx_comp_vulns_vuln ON component_vulnerabilities(vuln_id)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_app_host ON snapshots(app_id, host_id, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_collected ON snapshots(collected_at)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_platform_seen ON hosts(platform, last_seen_at)`,
		`CREATE INDEX IF NOT EXISTS idx_tls_certs_host ON tls_certs(host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tls_certs_app ON tls_certs(app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_change_events_time ON change_events(occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_change_events_app ON change_events(app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_service_edges_source ON service_edges(source_app_id, source_host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_security_findings_app ON security_findings(app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_vex_cve_app ON vex_statements(cve_id, app_id)`,
		`CREATE INDEX IF NOT EXISTS idx_agents_last_seen ON agents(last_seen_at DESC)`,
	}
}
