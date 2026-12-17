package server

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// DefaultTenantID is used across all single-tenant OSS deployments so zero configuration is required
// while enabling commercial multi-tenant control planes (e.g. karon-cloud) to import internal/server
// as a Go module with zero forks.
const DefaultTenantID = "default"

type tenantCtxKey struct{}

var reValidTenantID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// TenantResolver extracts a tenant identifier from an incoming HTTP request (e.g. subdomain, JWT claim,
// or API key mapping) when running Karon inside a multi-tenant control plane.
type TenantResolver func(r *http.Request) string

// TenantScopedTables lists every tenant-owned SQL table protected by Postgres Row-Level Security (RLS).
var TenantScopedTables = []string{
	"apps",
	"hosts",
	"processes",
	"components",
	"snapshots",
	"tls_certs",
	"change_events",
	"service_edges",
	"security_findings",
	"vex_statements",
	"agents",
}

// NormalizeTenantID validates and normalizes a tenant slug, falling back to DefaultTenantID.
func NormalizeTenantID(raw string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if clean == "" || !reValidTenantID.MatchString(clean) {
		return DefaultTenantID
	}
	return clean
}

// WithTenant attaches a normalized tenant ID to ctx.
func WithTenant(ctx context.Context, tenantID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, tenantCtxKey{}, NormalizeTenantID(tenantID))
}

// TenantFromContext extracts the active tenant ID from ctx, defaulting to DefaultTenantID in OSS single-tenant mode.
func TenantFromContext(ctx context.Context) string {
	if ctx == nil {
		return DefaultTenantID
	}
	if v, ok := ctx.Value(tenantCtxKey{}).(string); ok && v != "" {
		return NormalizeTenantID(v)
	}
	return DefaultTenantID
}

// GeneratePostgresRLSDDL returns idempotent PostgreSQL 16 Row-Level Security (RLS) DDL statements
// enforcing strict per-tenant data isolation using `current_setting('app.current_tenant', true)`.
func GeneratePostgresRLSDDL() []string {
	stmts := make([]string, 0, len(TenantScopedTables)*3)
	for _, tbl := range TenantScopedTables {
		stmts = append(stmts,
			fmt.Sprintf(`ALTER TABLE %s ENABLE ROW LEVEL SECURITY`, tbl),
			fmt.Sprintf(`DROP POLICY IF EXISTS karon_tenant_isolation ON %s`, tbl),
			fmt.Sprintf(`CREATE POLICY karon_tenant_isolation ON %s USING (tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant', true), ''), 'default')) WITH CHECK (tenant_id = COALESCE(NULLIF(current_setting('app.current_tenant', true), ''), 'default'))`, tbl),
		)
	}
	return stmts
}

// ApplyPostgresTenantSession scopes a PostgreSQL transaction to the active tenant in ctx via SET LOCAL.
// On SQLite, this is a safe no-op.
func (s *Store) ApplyPostgresTenantSession(ctx context.Context, tx *sql.Tx) error {
	if s.dialect != dialectPostgres || tx == nil {
		return nil
	}
	tid := TenantFromContext(ctx)
	_, err := tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tid)
	return err
}

// EnsurePostgresRLS enables PostgreSQL Row-Level Security policies across all tenant-scoped tables.
// On SQLite this returns nil cleanly.
func (s *Store) EnsurePostgresRLS(ctx context.Context) error {
	if s.dialect != dialectPostgres {
		return nil
	}
	for _, stmt := range GeneratePostgresRLSDDL() {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply postgres RLS (%s): %w", stmt, err)
		}
	}
	return nil
}

// ListTenants returns distinct tenant_ids currently present in the store (always includes DefaultTenantID when data exists).
func (s *Store) ListTenants(ctx context.Context) ([]string, error) {
	rows, err := s.query(ctx, `SELECT DISTINCT tenant_id FROM apps ORDER BY tenant_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tid string
		if rows.Scan(&tid) == nil && tid != "" {
			out = append(out, tid)
		}
	}
	if len(out) == 0 {
		return []string{DefaultTenantID}, nil
	}
	return out, nil
}
