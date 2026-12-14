# Server Rules (`internal/server`)

- **SQL safety**: Use parameterized `?` placeholders everywhere; never interpolate user or agent strings into SQL statements.
- **Transactional snapshot replacement**: `IngestSnapshot` must upsert hosts/apps and replace active `processes`/`components` for each `(app_id, host_id)` atomically inside a single transaction while appending to `snapshots`.
- **Non-blocking enrichment**: Snapshot ingestion (`POST /api/v1/snapshots`) must respond `202 Accepted` immediately and run OSV.dev / Grype CVE enrichment asynchronously.
- **Offline testability**: All CVE enrichment tests (`cve_test.go`) must mock OSV HTTP responses via `RoundTripper` / `osvBaseURL` and use in-memory SQLite (`:memory:`).
- **API parity**: Any JSON field added or changed in `db.go` or `api.go` must be mirrored in `web/src/types.ts` and covered by tests in `server_test.go`.
