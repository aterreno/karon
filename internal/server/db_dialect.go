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
			memory_rss_mb ` + floatType + ` NOT NULL DEFAULT 0,
			started_at TEXT NOT NULL DEFAULT '',
			artifact_modified_at TEXT NOT NULL DEFAULT '',
			is_unmapped INTEGER NOT NULL DEFAULT 0,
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
			updated_at TEXT NOT NULL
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
		`CREATE INDEX IF NOT EXISTS idx_processes_app_host ON processes(app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_runtime ON processes(runtime, runtime_version)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_host ON processes(host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_app_host ON components(app_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_host ON components(host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_components_purl ON components(purl)`,
		`CREATE INDEX IF NOT EXISTS idx_components_name ON components(name)`,
		`CREATE INDEX IF NOT EXISTS idx_comp_vulns_vuln ON component_vulnerabilities(vuln_id)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_app_host ON snapshots(app_id, host_id, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_collected ON snapshots(collected_at)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_platform_seen ON hosts(platform, last_seen_at)`,
	}
}
