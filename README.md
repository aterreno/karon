```text
                             .
                           .:|:.
                          .'ooo'.
                        .:ooooooo:.
                       .ooooooooooo.
                      .o''       ''o.
                      |   .-   -.   |
                     (|     ._.     |)
                      |    \___/    |
                       \           /
                     ___'-._____.-'___
                  .-'    /  ///  \    '-.
                 /      /  ////   \      \
                |   .  /  ////   @ |  .   |
                |   | |  ////      |  |   |
                |   | | ////       |  |   |
                |   | \////________/  |   |
                |   /  \_____________/ \  |
               /   /   /             \  \  \
              |   |___/_______________\__|  |
           .__|_____________________________|__.
         ./  \/\/\/\/\/\/\/\/\/\/\/\/\/\/\/\/\/  \.
        /==========================================\
       /|  /\                                  /\  |\
      / | /||\   _  __   _   ___   ___  _  _  /||\ | \
        |  ||   | |/ /  /_\ | _ \ / _ \| \| |  ||  |
        |  ||   | ' <  / _ \|   /| (_) | .` |  ||  |
        |  ||   |_|\_\/_/ \_\_|_\_\___/|_|\_|  ||  |
      __|__||__________________________________||__|__
     /         KARON — RUNTIME & CVE ATLAS            \
```

[![CI](https://github.com/aterreno/karon/actions/workflows/ci.yml/badge.svg)](https://github.com/aterreno/karon/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-indigo.svg)](./LICENSE)

**Karon** is a lightweight, open-source-powered discovery daemon (`karon-agent`), central inventory & CVE server (`karon-server`), and web dashboard that maps **what is actually running in production** across Kubernetes, Docker, VMware, cloud VMs, bare metal, and macOS — and joins that live tech landscape with open vulnerability data (**OSV.dev** & **Anchore Grype**).

---

## Architecture

```mermaid
flowchart LR
  subgraph Targets["Production & Local Hosts (K8s / Docker / VMware / Bare Metal / macOS)"]
    P["Running Processes (Java, Kotlin, Node, Python, Go, .NET, ...)"]
    A["karon-agent Daemon\n(/proc & gopsutil + Syft / native SBOM)"]
    P -->|inspect PID, runtime version, served folder| A
  end

  subgraph Central["Central Server (karon-server)"]
    API["REST API + Static Web UI\n(POST /api/v1/snapshots gzip)"]
    DB[("SQLite Inventory\nApps · Hosts · Processes · SBOM · CVEs")]
    CVE["CVE Enricher\n(OSV.dev Batch API + Anchore Grype)"]
    API --> DB
    CVE <--> DB
  end

  UI["Web Landscape UI\n(React + Vite + TypeScript)"]
  A -->|"CycloneDX 1.5 SBOM + Runtime Snapshot"| API
  UI <--> API
```

### Key Capabilities

- **Live Process, Runtime & Served-Folder Discovery** (`internal/agent/proc_crawler.go`):
  - Crawls running processes (`gopsutil`) + listening TCP ports.
  - Extracts exact versions for **Java / Kotlin (JVM)** (inspecting running `.jar` archives for `kotlin-stdlib`, Spring Boot, Quarkus, Micronaut, Ktor, and Tomcat `catalina.base`), **Node.js / Bun / Deno** (walking up to `package.json` & detecting Next.js, Express, NestJS, Vite), **Python** (`pyproject.toml`/`requirements.txt`/FastAPI/Django/Flask), **Go** (reading `debug/buildinfo` directly from compiled binaries), **COBOL** (zero-CGO ELF `DT_NEEDED` & `/proc/<pid>/maps` detection for GnuCOBOL `libcob.so`, Micro Focus / Rocket Visual COBOL, and IBM COBOL for Linux), **.NET**, **Ruby**, **PHP**, **Nginx**, **Postgres**, **Redis**, **Envoy**, and **HAProxy**.
  - Resolves the exact **served directory** (`served_dir`) for each running process and maps shared hosts/folders to named applications via `app_mappings`.
- **OS & Platform Intelligence** (`internal/agent/osinfo.go`, `internal/agent/zosmf.go`):
  - Captures OS distro/version, kernel, CPU/RAM, architecture (`amd64`, `arm64`, `s390x`, `ppc64le`), IPs, and hosting platform (`kubernetes`, `docker`, `vmware`, `aws`, `gcp`, `azure`, `bare-metal`, `ibm-z`, `ibm-zvm`, `ibm-zos`, `ibm-power`, `macos`).
  - Supports **Linux on IBM Z (`s390x`)** natively via static zero-CGO binaries + `/proc/sysinfo` detection, and **classic IBM z/OS** (CICS, COBOL, Db2, IBM MQ, WebSphere Liberty) agentlessly via **IBM z/OSMF / Zowe REST APIs**.
- **Standard CycloneDX 1.5 SBOMs** (`internal/agent/sbom.go`):
  - Automatically invokes **Anchore Syft** on discovered served folders/JARs when installed (bundled in `deploy/Dockerfile.agent`).
  - Falls back cleanly to native Go extractors (Go `debug/buildinfo`, `package-lock.json`/`package.json`, `requirements.txt`, `pom.xml`/JARs, `go.mod`, Linux `dpkg`/`apk`/`rpm`).
- **Vulnerability Enrichment & Org Blast Radius** (`internal/server/cve.go`):
  - Joins collected PURLs with **OSV.dev** (Batch API) and **Anchore Grype** (bundled in `deploy/Dockerfile.server`).
  - Visualizes blast radius in the Web UI: affected apps, environments, teams, hosts, served folders, and fixed package versions.

---

## Quick Start

### Prerequisites (macOS / Homebrew)
Install all required build, SBOM/CVE, Kubernetes, and VM lab tooling in one command via [Brewfile](./Brewfile):
```bash
brew bundle   # or: make setup-brew
```

### Option 1: Interactive Local Dev Lab (Recommended)
Spins up `karon-server` (with optional enterprise demo data), **3 real live local services** (Node.js, Python 3, Go) under `testenv/apps/`, and `karon-agent` reporting them in real time:

```bash
make dev-lab
# Open http://127.0.0.1:8080 (Ctrl+C stops all services cleanly)
```

### Option 2: Run Server & Agent Manually

```bash
# 1. Build Go binaries + React web UI
make build

# 2. Start central server with sample K8s/VMware/bare-metal data
./bin/karon-server --addr=:8080 --db=karon.db --web-dir=web/dist --seed-demo

# 3. Run the agent once on your machine to submit live local processes
./bin/karon-agent --once --server=http://localhost:8080 --app=my-mac --env=dev --team=engineering

# Or inspect discovered JSON locally without a server:
./bin/karon-agent --dry-run
```

### Option 3: Containerized Test Lab (Linux `/proc` + Syft + Grype)

```bash
make docker-lab
# Runs: docker compose -f deploy/docker-compose.test.yml up --build
```

---

## Testing Suite

Karon includes unit tests, integration tests, frontend component tests, and a full live local E2E harness:

| Layer | Command | What It Verifies |
| :--- | :--- | :--- |
| **Go Unit & Integration** | `make test-go` (`go test -v -race ./...`) | Config & `app_mappings`, JVM/Kotlin/Spring Boot JAR inspection, Tomcat/Node/Python/Go served-folder resolution, native SBOM extractors (`dpkg`/`apk`/`npm`/`pip`/`maven`/`go.mod`), gzipped client submit, offline OSV.dev batch CVE enrichment + blast-radius joins, SQLite persistence, multi-app attribution, and REST API routes. |
| **Frontend Component Tests** | `make test-web` (`npm --prefix web test`) | Vitest + React Testing Library checks for Landscape Overview KPIs, Runtimes Matrix served-folder drill-down, and CVE Blast Radius expansion. |
| **Full Local E2E Lab** | `make test-e2e` (`./scripts/e2e-local.sh`) | Launches real Node.js, Python 3, and Go servers + `karon-server` + `karon-agent --once`, asserts discovered runtimes, served folders, SBOM libraries (`lodash`, `axios`, `cryptography`), CycloneDX 1.5 SBOM export, and HTTP 200 Web UI, then tears everything down. |
| **Docker Linux Lab** | `make docker-lab` | Real Alpine Linux containers + Anchore **Syft** (agent) + Anchore **Grype** (server). |
| **Local Kubernetes Cluster (`kind`)** | `make k8s-lab` | Boots a real local `kind` K8s cluster with our read-only `hostPID: true` DaemonSet (`testenv/k8s-lab.yaml`) discovering Node & Python pods via `/proc/<pid>/root` + Syft. |
| **Local Linux VM (`lima`)** | `make vm-lab` | Boots a real Ubuntu 24.04 Linux VM (`testenv/lima-vm.yaml`) with a backdated 2021 legacy service + hardened least-privilege `karon-agent` systemd unit (`CPUQuota=10%`, `MemoryMax=128M`). |
| **Local IBM Z Mainframe Lab** | `make mainframe-lab` | Runs a real `linux/s390x` IBM Z container via Docker QEMU emulation executing `karon-agent-linux-s390x` + a local IBM z/OSMF REST API emulator (`testenv/mainframe-lab/`) streaming live `ibm-z` and `ibm-zos` LPAR snapshots. |

---

## Production & Cloud Demo Deployment

### 1-Click Live Demo on Render (Free Docker Tier)
Deploys the integrated Landing Page (`/`), Live Dashboard (`/app`), Go REST API, SQLite, and Anchore Grype with sample enterprise data pre-seeded (`render.yaml`):

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/aterreno/karon)

### Deploy on Fly.io (`fly.toml`)
```bash
fly launch --copy-config --no-deploy
fly deploy
```

### Self-Hosted Infrastructure
- **Legacy Bare Metal / VMware (RHEL 6/7/8/9, CentOS 7, Ubuntu 18.04+, no git/Go/Docker/Syft required)**:
  - **One-line install** (auto-detects `amd64`/`arm64` and `systemd` vs zero-daemon `cron` mode):
    ```bash
    curl -fsSL https://raw.githubusercontent.com/aterreno/karon/main/scripts/install-agent.sh | \
      sudo KARON_SERVER_URL="https://karon.internal:8080" KARON_APP_NAME="warehouse-erp" KARON_ENV="prod" sh
    ```
  - **Air-gapped / manual binary**: download the pre-built static zero-glibc binary (`karon-agent-linux-amd64` / `arm64`) from [GitHub Releases](https://github.com/aterreno/karon/releases/latest) (or build from source with `make build-linux`).
  - **Fleet rollout across 100s of VMs**: `ansible-playbook -i inventory.ini deploy/ansible/karon-agent.yml -e karon_server_url=https://karon.internal`.
- **Kubernetes DaemonSet**: `kubectl apply -f https://raw.githubusercontent.com/aterreno/karon/main/deploy/k8s/daemonset.yaml` (runs with `hostPID: true`, read-only root filesystem, and ConfigMap config).
- **Docker Compose**: `docker compose -f deploy/docker-compose.yml up --build`.

---

## Antigravity Agentic SDLC Config

This repository is pre-configured for **Antigravity Agentic SDLC**:

- **Hierarchical Rules**:
  - `GEMINI.md` (repo-wide architecture invariants & mandatory SDLC gates) & `AGENTS.md`
  - `internal/agent/GEMINI.md`, `internal/server/GEMINI.md`, `web/GEMINI.md` (directory-scoped engineering rules)
- **Workspace Skills (`.agents/skills/`)**:
  - `karon-sdlc` — End-to-end feature/fix delivery & verification runbook
  - `local-e2e-lab` — Local & Docker E2E test lab operations
  - `add-runtime-detector` — Recipe for adding new runtime/framework detectors & SBOM extractors
- **Lifecycle Hook (`.agents/hooks.json`)**:
  - `karon-safety-gate` (`PreToolUse` on `run_command`) guards against accidental destructive shell/git operations.

---

## License

Copyright 2026 Antonio Terreno.

Licensed under the **Apache License, Version 2.0** — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for details.
