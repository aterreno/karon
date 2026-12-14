# Karon — Workspace Rules & Agentic SDLC Standards

Karon is an enterprise runtime discovery daemon (`karon-agent`), central SBOM/CVE inventory server (`karon-server`), and React/TypeScript web console (`web/`) that maps what is **actually running in production** (OS, runtimes, versions, served folders, libraries) and joins it with open CVE feeds (OSV.dev / Anchore Grype).

## Repository Map

- `cmd/karon-agent/` — Daemon CLI (`--config`, `--once`, `--dry-run`, `--interval`, `--zosmf-url`, `--zosmf-only`).
- `cmd/karon-server/` — Central API + SPA server (`--addr`, `--db`, `--web-dir`, `--seed-demo`, `--enable-grype`).
- `internal/model/` — Shared domain types (`Snapshot`, `HostInfo`, `ProcessInfo`, `CycloneDXBOM`, `VulnerabilityRecord`).
- `internal/agent/` — Cross-platform OS collector (`/proc/sysinfo` for IBM Z), live process/runtime/served-folder crawler (`proc_crawler.go`, native ELF/maps COBOL detector `cobol.go`), agentless IBM z/OSMF/Zowe collector (`zosmf.go`), Syft + native SBOM extractors, gzipped HTTP client.
- `internal/server/` — Pure-Go SQLite store (`modernc.org/sqlite`), OSV.dev + Grype CVE enricher, EOL intelligence (`eol.go`), REST API, demo seeder.
- `web/` — React 19 + Vite + TypeScript + Tailwind CSS v4 landing page (`/`) & landscape console (`/app`) + Vitest tests.
- `testenv/` & `scripts/e2e-local.sh` — Reproducible local multi-runtime E2E lab (Node.js, Python 3, Go), local K8s lab (`k8s-lab.yaml`), Ubuntu Lima VM lab (`lima-vm.yaml`), and IBM Z `s390x` compiled COBOL + z/OSMF lab (`testenv/mainframe-lab/`).
- `deploy/` & `Brewfile` — Dockerfiles (bundling Syft & Grype), Docker Compose, Kubernetes DaemonSet, hardened systemd/cron/Ansible/VMware templates, Render/Fly configs, and Homebrew `Brewfile`.

## Architectural Invariants

1. **Cross-platform agent**: `karon-agent` must compile and work cleanly on Linux (`amd64`, `arm64`, `s390x`, `ppc64le`) and macOS (`darwin/arm64`). Never break macOS local testing when adding Linux `/proc` features.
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
