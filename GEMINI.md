# Karon — Workspace Rules & Agentic SDLC Standards

Karon is an enterprise runtime discovery daemon (`karon-agent`), central SBOM/CVE inventory server (`karon-server`), and React/TypeScript web console (`web/`) that maps what is **actually running in production** (OS, runtimes, versions, served folders, libraries) and joins it with open CVE feeds (OSV.dev / Anchore Grype).

## Repository Map

- `cmd/karon-agent/` — Daemon CLI (`--config`, `--once`, `--dry-run`, `--interval`).
- `cmd/karon-server/` — Central API + SPA server (`--addr`, `--db`, `--web-dir`, `--seed-demo`).
- `internal/model/` — Shared domain types (`Snapshot`, `HostInfo`, `ProcessInfo`, `CycloneDXBOM`, `VulnerabilityRecord`).
- `internal/agent/` — Cross-platform OS collector, live process/runtime/served-folder crawler, Syft + native SBOM extractors, gzipped HTTP client.
- `internal/server/` — Pure-Go SQLite store (`modernc.org/sqlite`), OSV.dev + Grype CVE enricher, REST API, demo seeder.
- `web/` — React 19 + Vite + TypeScript + Tailwind CSS v4 landscape UI + Vitest tests.
- `testenv/` & `scripts/e2e-local.sh` — Reproducible local multi-runtime E2E lab (Node.js, Python 3, Go).
- `deploy/` — Dockerfiles (bundling Syft & Grype), Docker Compose (prod & test lab), Kubernetes DaemonSet, systemd unit.

## Architectural Invariants

1. **Cross-platform agent**: `karon-agent` must compile and work cleanly on both Linux (`amd64`/`arm64`) and macOS (`darwin/arm64`). Never break macOS local testing when adding Linux `/proc` features.
2. **Zero-CGO Go binaries**: Keep `modernc.org/sqlite` (pure Go) so `CGO_ENABLED=0` static builds always succeed for containers, VMs, and bare metal.
3. **Read-only inspection**: The agent only *observes* running processes and served directories; never mutate target application files or signal target workloads.
4. **Standard CycloneDX 1.5 SBOMs**: Every extracted dependency must emit valid PURLs (e.g., `pkg:npm/%40scope/name@ver`, `pkg:maven/group/artifact@ver`, `pkg:golang/mod@vX.Y.Z`, `pkg:pypi/name@ver`) so OSV.dev and Grype matching remain accurate.
5. **Graceful offline fallbacks**: Syft (agent) and Grype/OSV.dev (server) are optional at runtime; native extractors and cached DB state must always keep the system functional offline.

## Agentic SDLC Verification Gates

Before considering any code change complete:

1. **Go unit & integration tests (with race detector)**:
   ```bash
   go test -v -race ./...
   ```
2. **Frontend tests & production bundle**:
   ```bash
   npm --prefix web test && npm --prefix web run build
   ```
3. **Full binary build**:
   ```bash
   make build
   ```
4. **Local E2E environment check** (when changing agent discovery, ingestion, API contracts, or UI wiring):
   ```bash
   ./scripts/e2e-local.sh
   ```

## Workspace Skills

Use the project skills under `.agents/skills/` when relevant:
- `karon-sdlc`: Full agentic SDLC workflow from scoping through verification and commit.
- `local-e2e-lab`: Running and troubleshooting the local & Docker E2E test labs.
- `add-runtime-detector`: Adding a new runtime/framework detector and SBOM extractor.
