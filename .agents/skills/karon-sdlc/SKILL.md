---
name: karon-sdlc
description: >-
  End-to-end Agentic SDLC runbook for developing, verifying, and shipping changes
  in the Karon repository (Go agent, Go server, SQLite/CVE engine, React web UI,
  and Docker/K8s manifests). Use when planning or delivering features, bugfixes,
  or refactors in Karon.
---

# Karon Agentic SDLC Runbook

Follow this structured lifecycle for every non-trivial change in Karon.

## 1. Scope & Architecture Check
- Inspect `internal/model/types.go` first if the change touches snapshot or API schemas.
- Check scoped rules (`GEMINI.md`, `internal/agent/GEMINI.md`, `internal/server/GEMINI.md`, `web/GEMINI.md`) for invariants in the touched layer.
- Keep `CGO_ENABLED=0` compatibility (no CGO dependencies) and Linux + macOS parity.

## 2. Implement with Parity
- **Model/API changes**: Update Go structs in `internal/model/types.go` / `internal/server/db.go` AND matching TypeScript interfaces in `web/src/types.ts` together.
- **Agent collectors**: Include both Syft path compatibility and native fallback extractors where applicable.
- **Database changes**: Keep `migrate()` in `internal/server/db.go` idempotent (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`).

## 3. Automated Quality Gates (Required)
Run all automated test suites and verify zero failures:

```bash
# 1. Go unit & integration tests with race detector
go test -v -race ./...

# 2. Frontend Vitest suite + TypeScript & Vite production build
npm --prefix web test && npm --prefix web run build

# 3. Full binary + web build
make build
```

## 4. End-to-End Environment Verification
When modifying process crawling, SBOM extraction, snapshot ingestion, CVE joins, or API routes, run the live local E2E suite:

```bash
./scripts/e2e-local.sh
```

Verify that real Node.js, Python, and Go workloads are discovered with accurate runtime versions, served directories, SBOM components, CycloneDX 1.5 exports, and HTTP 200 Web UI.

## 5. Security & Hygiene Review
- Confirm no secrets, API keys, or local `.db` artifacts are staged (`git status`).
- Confirm all SQL queries use `?` placeholders and all agent subprocesses enforce timeouts.
- Update `README.md` if CLI flags, config keys, or deployment steps changed.
