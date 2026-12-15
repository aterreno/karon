# Changelog

All notable changes to Karon are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.1] — 2026-12-15
### Security & Hardening
- Cleared all `web/` devDependency advisories (`npm audit`: **0 vulnerabilities** via Vitest 5 upgrade), bumped CI & release builds to patched Go `1.27.x` (`govulncheck`: **0 vulnerabilities** across stdlib and all modules), and added `govulncheck ./...` + `npm audit --audit-level=high` continuous self-scanning to GitHub Actions CI.
- Added defense-in-depth browser CSRF protection (`Origin` / `Sec-Fetch-Site`) on cookie-authenticated mutating API endpoints (`POST`/`PUT`/`PATCH`/`DELETE`).
- Added bounded per-IP token-bucket rate limiting on `/api/v1/search`, `/api/v1/mcp`, and `/auth/*/login`, plus a bounded concurrent snapshot ingest semaphore (`HTTP 429 Retry-After: 2`).
- Added explicit 3-second `context.WithTimeout` deadlines to macOS `osinfo.go` subprocess probes.
- Added CISO/InfoSec root documentation: `SECURITY.md`, `CHANGELOG.md`, and `docs/EXECUTIVE_BRIEF.md`.

### Integrations & Observability
- Made ServiceNow Table API sync **100% idempotent** (`GET` lookup by `correlation_id` → `PATCH` update in place, eliminating duplicate CMDB CIs and duplicate incidents across repeated syncs).
- Added first-class server-side **DX (`getdx.com`)** catalog sync (`POST /api/v1/integrations/dx/sync`, `KARON_DX_API_TOKEN`, `KARON_DX_API_URL`) and Console UI trigger.
- Added ready-to-import Grafana Prometheus dashboard (`deploy/grafana/karon-dashboard.json`).
- Wired live OpenTelemetry OTLP/HTTP export, native DX sync, and 2x idempotent ServiceNow verification into `testenv/mock-prod`.

### Performance & Quality
- Added **2,500-host / 25,000-component** enterprise scale benchmarks (`ListApps` 37 ms, `GlobalSearch` 44 ms, `Overview` 70 ms) and automated 500-host latency SLA assertions.
- Expanded Playwright real-browser Chromium E2E suite to sweep **all 15 Console tabs** with zero console/page errors, and increased Go unit test coverage across `internal/model`, `internal/version`, `internal/server`, and `internal/agent`.

## [1.0.0] — 2026-12-15
### Production GA Release
- **Non-root, pinned containers**: `alpine:3.22`, pinned `anchore/grype:v0.122.1` & `syft:v1.18.1`, non-root `USER 10001:10001`, native Docker `HEALTHCHECK`.
- **PostgreSQL Multi-Replica HA**: Session-pinned `pg_try_advisory_lock` for singleton background jobs, tracked `schema_migrations`, and consistent SQLite hot backups (`--backup`).
- **Zero-Config Kubernetes DaemonSet Auto-Attribution**: `/proc/<pid>/cgroup` container IDs joined with node-scoped Pod labels & `@sha256:` image digests + minimal read-only RBAC in Helm chart.
- **Provider-Agnostic OIDC Discovery SSO**: Support for Google Workspace, Microsoft Entra ID, Okta, Keycloak, and Auth0 via `--oidc-issuer`.
- **Connected Agent Fleet Health & mTLS Cert Expiry Radar**: `GET /api/v1/agents`, `karon_agents_*` Prometheus gauges, and live X.509 client-cert expiry alerts in the Console.
- **OpenTelemetry OTLP/HTTP Metrics Exporter**: Zero-dependency `--otlp-endpoint` push for Datadog, Dynatrace, New Relic, and Grafana Cloud.
- **Agent Resilience & Native Packaging**: Jittered exponential backoff + bounded local disk spool (`KARON_SPOOL_DIR`), native Windows Service SCM (`KaronAgent`), `.deb`/`.rpm` Linux packages, Cosign-signed CycloneDX 1.5 release SBOM, Vite lazy code-splitting, Playwright browser E2E, and CI Docker Compose `mock-prod-smoke`.

## [0.9.0] — 2026-12-15
- Org-wide Mend Renovate preset (`/api/v1/renovate-preset.json`), built-in read-only MCP Server (`POST /api/v1/mcp` & `--mcp-stdio`), server-side mTLS agent auth, SHA-256 hash-chained SIEM audit stream, fuzz targets, and 19-container local `mock-prod` estate.

## [0.8.0] — 2026-12-15
- Per-app Mend Renovate configs, Claude Code & GitHub Copilot fix kits, and cross-team RBAC / HTTP security header hardening.

## [0.7.0] — 2026-12-14
- Live Service Dependency & Attack-Path Graph, Passive Runtime Hardening Audit, OpenVEX v0.2.0 triage, Slack digests, ServiceNow CMDB/Incident integration, Pre-Deploy CI image gate, Boardroom HTML/PDF briefing, and YAML RBAC.
