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

[![CI](https://github.com/karon-sh/karon/actions/workflows/ci.yml/badge.svg)](https://github.com/karon-sh/karon/actions/workflows/ci.yml)
[![Docs & Homepage](https://img.shields.io/badge/Docs_%26_Homepage-GitHub_Pages-06b6d4.svg)](https://karon.sh/)
[![Live Demo](https://img.shields.io/badge/Live_Console-Render-6366f1.svg)](https://demo.karon.sh/app)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-indigo.svg)](./LICENSE)

- **Homepage, Docs & Direct Installers (`karon.sh`)**: [https://karon.sh](https://karon.sh) · `curl -fsSL https://karon.sh/install.sh | sudo sh`
- **Interactive Live Landscape Console**: [https://demo.karon.sh](https://demo.karon.sh)
- **Zero-Clone OCI Helm Chart**: `helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon -n karon-system --create-namespace`
- **Reproducible Multi-Cloud & Mainframe Verification Lab**: [github.com/karon-sh/karon-cloud-lab](https://github.com/karon-sh/karon-cloud-lab) *(OpenTofu testbed: AWS, GCP/GKE, Azure, Windows IIS, RHEL 9 SELinux, IBM Z `s390x`/z/OS, and 21 live runtimes — zero demo data)*
- **Executive, InfoSec & Contributing Docs**: [Executive Brief (CISO/CIO/CTO)](./docs/EXECUTIVE_BRIEF.md) · [Security Policy & Threat Model](./SECURITY.md) · [3rd-Party Integrations](./docs/INTEGRATIONS.md) · [Contributing & DCO](./CONTRIBUTING.md) · [Changelog](./CHANGELOG.md)

**Karon (`v2.0.0`)** is a lightweight, open-source runtime discovery daemon (`karon-agent`), central HA inventory & CVE server (`karon-server`), and React web console that maps **what is actually running in production** — including software deployed years ago, backend brokers/datastores (Kafka, RabbitMQ, Elasticsearch, OpenSearch, Valkey, NATS, ClickHouse, Cassandra, etcd, Vault, Consul), AI/LLM inference servers (Ollama, vLLM, Triton, TGI, llama.cpp, vector DBs + CycloneDX 1.5 ML-BOM), and managed cloud PaaS (AWS RDS/MSK/ElastiCache/EKS, GCP Cloud SQL/Memorystore/GKE, Azure SQL/Redis/AKS) — across **Kubernetes (zero-config pod attribution & `/version` EOL), Docker, VMware vCenter/ESXi, AWS/GCP/Azure serverless, Windows Server (IIS/.NET Service), Linux VMs & bare metal, IBM AIX, and IBM Z mainframes (`s390x` & agentless z/OSMF/Zowe)**, joined automatically with **OSV.dev**, **Anchore Grype**, **CISA KEV**, **FIRST.org EPSS**, passive **in-memory loaded reachability**, and **End-of-Life (EOL)** intelligence.

---

## Architecture

```mermaid
flowchart LR
  subgraph Targets["Production Fleets (K8s DaemonSet · Docker · VMware · Windows · Linux · AIX · IBM Z / z/OS · Cloud Serverless)"]
    P["Live Processes (Java, Kotlin, Node, Python, Go, .NET, COBOL, CICS, Db2, Rust, PHP, ...)"]
    A["karon-agent / Agentless Collectors\n(/proc + cgroup K8s attribution + Syft/native SBOM + disk spool)"]
    P -->|read-only inspect + on-host secret redaction| A
  end

  subgraph Central["Central Server (karon-server · Non-Root UID 10001 · Multi-Replica HA)"]
    API["HTTPS / Strict mTLS · OIDC SSO (Google/Entra/Okta) · RBAC · MCP"]
    DB[("PostgreSQL HA (Advisory Locks) / SQLite\nApps · Hosts · Agents · SBOM · CVEs · OpenVEX · Audit")]
    CVE["CVE / KEV / EPSS / EOL Engine\n(OSV.dev + Pinned Anchore Grype + Attack Paths)"]
    API --> DB
    CVE <--> DB
  end

  OUT["Ecosystem Integrations\nWeb Console · Slack · ServiceNow (Idempotent) · DX · Renovate · Claude/Copilot MCP · Prometheus/Grafana · OTLP · SIEM"]
  A -->|"Gzipped CycloneDX 1.5 + Runtime Snapshot (mTLS)"| API
  API --> OUT
```

### Verified Enterprise Scale Benchmarks (`v1.2.0`)

Measured via `go test -bench=. ./internal/server/... ./internal/agent/...` ([scale_bench_test.go](./internal/server/scale_bench_test.go)):

| Workload | Scale | Measured Latency / Throughput |
|---|---|---|
| `GetOverview` | **2,500 hosts / 25,000 SBOM components** | **70.5 ms** |
| `ListApps` | **2,500 hosts / 500 apps** | **37.2 ms** |
| `GlobalSearch ("log4j")` | **2,500 hosts / 25,000 SBOM components** | **44.0 ms** |
| `Snapshot Ingest` | Continuous fleet heartbeats | **1.14 ms/op** (~875 snapshots/sec) |
| `Org Renovate Preset` | Live fleet preset generation | **0.67 ms/op** (~1,485 req/sec) |
| `Agent Redact + Classify` | `GOMAXPROCS=1` single-core cap | **18 KB/op** (45 allocs/op) |

### Key Capabilities

- **Live Process, Runtime & Served-Folder Discovery — Full Top 10+ Languages** (`internal/agent/proc_crawler.go`, `internal/agent/languages.go`):
  - Crawls running processes (`gopsutil`) + listening TCP bindings & exposure (`internet` / `network` / `loopback`).
  - Extracts exact versions, frameworks, and native lockfile/binary CycloneDX 1.5 SBOMs across **Python** (`poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt`, FastAPI/Django/Flask), **JavaScript & TypeScript** (`node`/`bun`/`deno`/`tsx`, Next.js/NestJS/Express/Fastify + static SPA/CDN), **Java / Kotlin / Scala** (JVM JAR inspection, Spring Boot, Tomcat, Quarkus, Micronaut, Ktor, Akka/Pekko/Play/ZIO, `pom.xml`, `gradle.lockfile`), **C# / .NET & .NET Framework** (`dotnet`, Windows IIS `w3wp.exe` + `applicationHost.config`, NuGet `*.deps.json`/`packages.config`/`*.csproj`), **C / C++** (pure-Go ELF/Mach-O `libstdc++`/`libc++` & GCC/Clang `.comment`, `conan.lock`, `vcpkg.json`), **Go** (`debug/buildinfo` + `go.mod`), **Rust** (`rustc` binary metadata, `.dep-v0` `cargo-auditable`, Axum/Actix/Rocket/Tonic, `Cargo.lock`), **PHP** (Laravel/Symfony/WordPress, `composer.lock`), **Ruby** (Rails/Sidekiq/Puma/Sinatra, `Gemfile.lock`), **Swift** (Vapor, `Package.resolved`), **Elixir / BEAM** (Phoenix, `mix.lock`), **COBOL** (zero-CGO ELF `DT_NEEDED` & `/proc/<pid>/maps` for GnuCOBOL, Micro Focus, IBM COBOL), plus **Nginx, Apache, Envoy, HAProxy, Oracle, MSSQL, PostgreSQL, MySQL, MongoDB, Redis, RabbitMQ, Kafka, and ActiveMQ**.
  - Resolves the exact **served directory** (`served_dir`) for each running process and maps shared hosts/folders to named applications via `app_mappings`.
- **OS & Platform Intelligence** (`internal/agent/osinfo.go`, `internal/agent/aix.go`, `internal/agent/zosmf.go`, `internal/agent/vcenter.go`):
  - Captures OS distro/version, kernel, CPU/RAM, architecture (`amd64`, `arm64`, `s390x`, `ppc64le`, `ppc64`), IPs, and hosting platform (`kubernetes`, `docker`, `vmware`, `vmware-esxi`, `vcenter`, `aws`, `gcp`, `azure`, `bare-metal`, `aix`, `ibm-z`, `ibm-zvm`, `ibm-zos`, `ibm-power`, `macos`).
  - **Linux on IBM Z (`s390x`) & IBM AIX (`ppc64`)**: Native static binaries with `/proc/sysinfo`, `oslevel -s`, `lslpp -Lc`, and ELF/maps COBOL discovery.
  - **Agentless Enterprise Collectors**: Polls **IBM z/OS** (CICS, COBOL, Db2, IBM MQ, WebSphere Liberty via z/OSMF / Zowe) and **VMware vCenter / ESXi 6.0–8.0** (vSphere REST API) with zero software installed on hypervisors or LPARs.
  - **Ultra-Legacy POSIX Probe** (`scripts/karon-legacy-probe.sh`): Zero-dependency `/bin/sh` probe for Linux kernel 2.6.x (SLES 10, openSUSE 11.1, RHEL 5/6) and AIX 7.1 over SSH or cron.
- **Standard CycloneDX 1.5 SBOMs & Frontend Libraries** (`internal/agent/sbom.go`, `internal/agent/frontend.go`):
  - Automatically invokes **Anchore Syft** on discovered served folders/JARs when installed (bundled in `deploy/Dockerfile.agent`).
  - Falls back cleanly to native Go extractors (Go `debug/buildinfo`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json`, `requirements.txt`, `pom.xml`/JARs, `go.mod`, Linux `dpkg`/`apk`/`rpm`, AIX `lslpp`).
  - **Static Frontend & SPA Library Scanner**: Automatically parses Nginx `root` and Apache `DocumentRoot` directives and scans served web directories for versioned `.js`/`.css` assets, minified license banners (`jQuery`, `React`, `AngularJS`, `Vue`, `Bootstrap`, `Lodash`, `Moment`, `DOMPurify`, `Chart.js`, `Handlebars`, `DataTables`), and HTML CDN `<script>`/`<link>` tags (`jsdelivr`, `unpkg`, `cdnjs`, `code.jquery.com`) — emitting standard `pkg:npm/...` PURLs matched live against OSV.dev & Grype.
- **Windows Server, IIS & .NET / NuGet Discovery** (`internal/agent/windows.go`, `scripts/install-agent.ps1`):
  - Native zero-CGO Windows static binary (`karon-agent-windows-amd64.exe` / `make build-windows`).
  - Parses IIS `applicationHost.config` to map running `w3wp.exe` AppPools to exact physical `served_dir` folders and listening bindings, extracts `.NET Framework 4.x` (`web.config`) and `.NET Core / 5–9` (`*.runtimeconfig.json`) versions, and builds native `pkg:nuget/...` CycloneDX SBOMs from `*.deps.json`, `packages.config`, and `*.csproj`.
- **Dual SQLite + PostgreSQL Persistence** (`internal/server/db.go`, `deploy/docker-compose.postgres.yml`):
  - Zero-config embedded SQLite for single-node/demo setups OR pure-Go **PostgreSQL (`pgx/v5`)** via `--db=postgres://...` / `KARON_DB=postgres://...` for HA multi-replica enterprise fleets.
- **AI Modernization & Remediation Assistant** (`internal/server/remediation.go`):
  - Generates grounded P0/P1/P2 upgrade playbooks (`GET /api/v1/apps/{id}/remediation`) with risk scores, exact ecosystem upgrade commands (`npm`, `Maven`, `PyPI`, `Go`, `NuGet`, `dnf`/`apt`/`apk`), and downloadable Markdown briefs — works 100% offline/air-gapped via Karon's deterministic playbook engine, and optionally enhances narratives via Gemini, OpenAI, or local air-gapped Ollama (`KARON_LLM_API_KEY` / `KARON_LLM_ENDPOINT`).
- **Vulnerability Enrichment, CISA KEV, EPSS + Reachability & Alerting** (`internal/server/cve.go`, `internal/server/kev.go`, `internal/server/epss.go`, `internal/server/webhook.go`):
  - Joins collected PURLs with **OSV.dev** (concurrent uncapped batch API with 24h alias caching) and **Anchore Grype** (bundled in `deploy/Dockerfile.server`).
  - Prioritizes the top 1% actually exploitable issues by combining **CISA KEV**, **FIRST.org EPSS** 30-day exploitation probability, and live **TCP listening bind exposure** (`0.0.0.0`/`::` internet-exposed vs. LAN vs. `127.0.0.1` loopback), surfaced via the one-click **`Exploitable`** filter.
  - Dispatches deduplicated **Slack / MS Teams / JSON webhook alerts** (`--webhook-url` / `KARON_WEBHOOK_URL`) whenever new `CRITICAL` or `CISA KEV` vulnerabilities appear across the estate.
  - Exposes native **Prometheus metrics** at `GET /metrics` (`karon_apps_total`, `karon_hosts_total`, `karon_eol_processes_total`, `karon_kev_vulnerabilities_total`, `karon_exploitable_cves_total`, `karon_tls_certs_expiring_total`, `karon_tls_certs_expired_total`, `karon_vulnerabilities_total{severity="..."}`, `karon_snapshots_ingested_total`).
- **Google Workspace SSO (OIDC), Drift Timeline, Passive TLS Certs & Compliance Audit Packs** (`internal/server/auth.go`, `internal/server/db_features.go`, `internal/agent/tls_scanner.go`, `internal/server/compliance.go`):
  - **Google OAuth2 / OIDC SSO**: Enable with `KARON_GOOGLE_CLIENT_ID`, `KARON_GOOGLE_CLIENT_SECRET`, and optional `KARON_GOOGLE_ALLOWED_DOMAINS` (HMAC-SHA256 HttpOnly session cookies). Zero-login **Demo Mode** remains completely intact when SSO is unconfigured.
  - **"What Changed?" Drift & Change Timeline**: Automatically diffs consecutive sweeps per host to capture runtime version drift, newly spawned shadow processes, stopped workloads, SBOM dependency changes, and expiring TLS certificates (`GET /api/v1/changes`).
  - **Passive TLS Certificate Expiry & Expanded DB/Middleware**: Inspects Nginx/Apache TLS certificates and PEM files with `crypto/x509` (plus optional fast loopback peek) to flag expired, expiring, self-signed, or weak-algorithm (`SHA1`/`MD5`) certificates (`GET /api/v1/certificates`), alongside live detection of **Oracle**, **MSSQL**, **PostgreSQL**, **RabbitMQ**, **Kafka**, and **ActiveMQ**.
  - **Regulatory Compliance & Audit Evidence Packs**: Evaluates live technical controls for **EU DORA**, **PCI-DSS 4.0**, **ISO 27001:2022**, and **EU NIS2** (`GET /api/v1/compliance?framework=dora`) with tamper-evident SHA-256 digests and one-click Markdown / JSON audit exports.
  - **Official Helm Chart, In-App Onboarding Wizard & Sigstore Cosign**: Deploy via `helm upgrade --install karon ./deploy/helm/karon`, generate ready-to-paste `--dry-run` onboarding commands inside `/app`, and verify GitHub Release checksums (`checksums.txt.sigstore.json`) and GHCR container images with keyless **Sigstore Cosign**.
- **Zero-Day Command Palette (`⌘K`), Code-to-Prod Provenance, Runtime Policy-as-Code, License Risk & Team Scorecards (`v0.6.0`)**:
  - **`⌘K` Global Zero-Day Search & Incident Brief** (`GET /api/v1/search?q=...`): Instant search across CVEs, SBOM libraries, SPDX licenses, runtimes, Git repos, and TLS certificates with 1-click Slack/Teams Markdown Blast Radius Briefs.
  - **Code-to-Prod Git Provenance** (`internal/agent/provenance.go`): Secret-scrubbed extraction of `git_repo`, `git_commit`, and `image_ref` from Go `debug/buildinfo`, JVM JAR `git.properties`/`MANIFEST.MF`, `.git/`, `package.json`, `Cargo.toml`, `pyproject.toml`, and OCI env vars.
  - **Runtime Policy-as-Code Gate** (`GET /api/v1/policies/evaluate`, `KARON_POLICY_FILE`): 6 built-in enterprise governance rules (KEV, prod EOL, expiring TLS, high-risk copyleft/source-available licenses, shadow processes, Git provenance) + copyable CI/CD `PASS`/`FAIL` deployment gates.
  - **Open-Source License Risk Governance** (`GET /api/v1/licenses`): Standard CycloneDX 1.5 `licenses[]` extraction & SPDX risk classification flagging `AGPL`, `GPL`, `SSPL`, and `BSL` production dependencies alongside weak-copyleft (`LGPL`/`MPL`) and permissive (`MIT`/`Apache-2.0`/`BSD`) libraries.
  - **Engineering Scorecards, 30-Day Burn-Down Trends & DX / Backstage Export** (`GET /api/v1/scorecards`, `GET /api/v1/apps/{id}/backstage`): Per-team `A`–`F` hygiene grades, daily historical burn-down charts, 1-click Backstage `catalog-info.yaml`, and offline DX (`getdx.com`) catalog JSON payload export.
- **Live Attack-Path Graph, Runtime Hardening, OpenVEX Triage, Slack/ServiceNow, Boardroom PDF & RBAC (`v0.7.0`)**:
  - **Live Service Dependency & Attack-Path Graph** (`GET /api/v1/topology`): Passively captures established outbound TCP connections to map live service-to-service & datastore (`Postgres`, `Oracle`, `MSSQL`, `Db2`, `Redis`, `Kafka`) dependencies and highlight **Attack Paths** from Internet/KEV workloads to Tier-1 assets.
  - **Passive Runtime Hardening Audit** (`GET /api/v1/posture`): Flags production `root` processes, exposed remote debuggers (JDWP `:5005`, Node `--inspect :9229`, `debugpy`), unencrypted exposed datastores, privileged Linux container capabilities (`CapEff`), plaintext CLI secrets (`secret-in-cmdline`), and plain HTTP `:80` listeners.
  - **OpenVEX v0.2.0 Triage & Time-Boxed Risk Acceptance** (`GET/POST/DELETE /api/v1/vex`): Record `not_affected` or `risk_accepted` (with mandatory expiry date) decisions honored by Runtime Policy Gates and exportable as standard OpenVEX JSON (`?format=openvex`).
  - **Slack Weekly Digests, ServiceNow CMDB/Incidents, Pre-Deploy CI Image Gate & Boardroom Briefing**: Automated Slack Block Kit executive digests (`KARON_DIGEST_INTERVAL=168h`), ServiceNow `cmdb_ci_appl` + P0 `incident` preview/push (`KARON_SERVICENOW_*`), pre-deploy CI image gate (`karon-agent --scan-image=<ref> --policy-fail-on=high`), 1-click print-to-PDF CTO/CISO Boardroom Briefing (`/api/v1/briefing?format=html`), and Google SSO YAML RBAC (`KARON_RBAC_FILE`) + Demo Role Switcher.
- **Mend Renovate (`renovate.json`), Claude Code & GitHub Copilot Fix Kits + Production Security Hardening (`v0.8.0`)**:
  - **Production-Grounded Mend Renovate Configs** (`GET /api/v1/apps/{id}/renovate`): Generates drop-in `renovate.json` per service pinning P0 CISA KEV fixes at `prPriority: 100`, blocking silent upgrades on unapproved `AGPL`/`BSL` licenses, flagging EOL runtimes, and excluding OpenVEX `not_affected` noise.
  - **Claude Code & GitHub Copilot Fix Prompts** (`GET /api/v1/apps/{id}/ai-prompts`): Zero-secret, zero-IP production-grounded prompts for **Claude Code** (XML-structured `<context>`/`<tasks>`/`<constraints>`/`<verification>`) and **GitHub Copilot** (`@workspace` PR prompt) covering CVEs, EOL runtimes, high-risk license replacements, and runtime hardening fixes.
  - **Enterprise Hardening Sweep**: Full cross-team RBAC isolation across all app sub-resources and `DELETE /vex/{id}`, strict `CSP` / `Permissions-Policy` / conditional `HSTS` headers, snapshot anti-DoS bounds (`413`), SSRF scheme validation, bounded agent caches, throttled post-ingest metrics aggregation, and orphan pruning (`service_edges`, `security_findings`, `change_events`).
- **Org-Wide Renovate Preset, Read-Only MCP Server (Claude/Copilot), mTLS Agent Auth, SHA-256 SIEM Audit Stream & Fuzz/Load Benchmarks (`v0.9.0`)**:
  - **Org-Wide Mend Renovate Preset** (`GET /api/v1/renovate-preset.json`): Any repo in the org adds `"extends": ["https://karon.internal:8080/api/v1/renovate-preset.json"]` to automatically inherit live fleet-wide P0 CISA KEV pins, legal license blocks, EOL priorities, and OpenVEX exclusions.
  - **Built-In Read-Only MCP Server** (`POST /api/v1/mcp` & `karon-server --mcp-stdio`): Zero-dependency Model Context Protocol JSON-RPC 2.0 server exposing 7 live tools (`karon_overview`, `karon_search_blast_radius`, `karon_get_app_context`, `karon_get_fix_kit`, `karon_get_attack_paths`, `karon_list_policy_violations`, `karon_get_team_scorecards`) and 3 resources directly to **Claude Code** and **GitHub Copilot**, RBAC-scoped with zero secrets/IPs.
  - **Server-Side mTLS Agent Auth & Tamper-Evident SIEM Audit Log**: Native TLS 1.2+/1.3 + X.509 client-certificate verification (`--tls-cert`, `--tls-key`, `--tls-client-ca`, `--mtls-require-agent`) and SHA-256 hash-chained JSONL audit streaming (`--audit-log` & `GET /api/v1/audit?format=jsonl`) for Splunk, Datadog, Sentinel, and Elastic.
- **Production GA Hardening, Zero-Config K8s Auto-Attribution, Generic OIDC, OTLP & Fleet Health (`v1.0.0`)**:
  - **Zero-Config Kubernetes DaemonSet Auto-Attribution** (`internal/agent/k8s_mapper.go`): Joins `/proc/<pid>/cgroup` container IDs against read-only node-scoped Kubernetes Pod metadata (`app.kubernetes.io/name`, `karon.io/team`, immutable `@sha256:` image digests) so one `helm install` maps an entire EKS/GKE/AKS cluster with zero per-app YAML.
  - **Connected Agent Fleet Health & mTLS Cert Expiry Radar** (`GET /api/v1/agents`, `Hosts & OS -> Connected Agents`): Tracks online/stale/offline agents, version drift, Syft status, scan latency, and X.509 mTLS client-certificate expiry countdowns (`<=30d` / expired) with matching `karon_agents_*` Prometheus gauges.
  - **Provider-Agnostic OIDC Discovery SSO** (`--oidc-issuer` / `KARON_OIDC_ISSUER`): Auto-discovers `/.well-known/openid-configuration` to authenticate via **Google Workspace, Microsoft Entra ID (Azure AD), Okta, Keycloak, or Auth0** (including Entra `preferred_username`/`upn` fallback).
  - **Multi-Replica PostgreSQL HA, OpenTelemetry OTLP & Hot Backups**: PostgreSQL `pg_try_advisory_lock` coordination for singleton background jobs, tracked `schema_migrations`, SQLite hot backups (`--backup`), zero-dependency OTLP/HTTP JSON metrics export (`--otlp-endpoint`), jittered exponential retry + bounded local disk spool (`KARON_SPOOL_DIR`), non-root `alpine:3.22` + pinned Grype/Syft containers, native Windows Service SCM (`KaronAgent`), `.deb`/`.rpm` + Cosign-signed CycloneDX SBOM releases, Vite lazy code-splitting, and Playwright real-browser E2E in CI.
  - **Fuzz-Tested Parsers & Measured Fleet Capacity** (`make fuzz`, `make bench`): 5 native Go fuzz targets (package-lock, Maven POM, `go.mod`, secret redaction, ELF/COBOL scanner — 116k+ fuzzed execs, 0 panics) + verified throughput of **`~1,004 parallel snapshots/sec`** on a single zero-CGO SQLite node (**30,000+ hosts @ 5-min cadence**, `4.7 ms` 100-host overview latency).
- **Autonomous Ops, Deep Topology, Connectors & Enterprise Scale (`v1.3.0` – `v2.0` Foundations)**:
  - **Container Image Signature, Mutable Tag & Digest Pinning Audit** (`internal/agent/posture.go`, `internal/server/policies.go`): Inspects Kubernetes `pod.Spec.Containers[].Image` and Docker image refs to flag mutable `:latest`/untagged images (`mutable-image-tag`), unpinned `@sha256:` digests (`unpinned-image-digest`), and missing Cosign/SLSA/Kyverno verification annotations (`unsigned-container-image`), backed by built-in policy rule #8 (`no-mutable-container-tags`).
  - **Real-Time Drift & Expiry Alerting + Bidirectional ServiceNow & Enterprise Connectors**: Instant webhook alerts (`--alert-cooldown`) for Shadow IT, TLS (`<= 14d`), mTLS (`<= 30d`), and CISA KEVs; HA-locked scheduled DX & ServiceNow syncs (`--dx-sync-interval`, `--servicenow-sync-interval`) with bidirectional CMDB pull + incident auto-resolution; plus **Microsoft Teams Adaptive Cards 1.4**, **Jira Remediation Epics** (embedding Renovate + Claude/Copilot prompts), and **PagerDuty Events API v2** KEV escalation (`internal/server/connectors.go`).
  - **Deep K8s Service/Ingress Topology, Opt-In `conntrack` & Interactive Graph**: Resolves K8s ClusterIPs, Endpoints, and Ingress backends to backing apps (`internal/agent/k8s_mapper.go`), supports read-only Linux `--net-conntrack` short-lived flow capture (`internal/agent/net_conntrack.go`), and provides protocol filters, Attack Paths toggle, bidirectional BFS **Blast-Radius Focus**, and **SVG / 2× PNG** diagram export in the console.
  - **Multi-Tenant RLS, 1-Click mTLS Enrollment, Multi-Enclave Federation, SCIM 2.0 & CI Overhead Budgets**: Pluggable `TenantResolver` + PostgreSQL 16 Row-Level Security (`--enable-postgres-rls`), short-lived agent enrollment tokens + zero-restart mTLS cert rotation (`--enroll-token`, `--enroll-ca-cert`), HMAC-signed gzipped spoke-to-hub enclave rollups (`--hub-url`, `--hub-enclave-id`), RFC 7643/7644 SCIM 2.0 dynamic group-to-RBAC sync with instant deprovisioning (`--scim-token`), automated Homebrew tap publishing, reproducible Playwright demo capture (`make record-demo`), and nightly overhead/10k-host scale benchmarks (`make bench-budget`).
- **Backend Infrastructure, In-Memory Reachability, AI/LLM ML-BOM, Managed Cloud PaaS & Impact Simulator (`v2.0.0`)**:
  - **First-Class Backend Brokers, Datastores & Full EOL Radar** (`internal/agent/backend_infra.go`, `internal/server/eol.go`): Passive version extraction & hardening checks (`kafka-plaintext`, `search-unauthenticated`, `infra-control-exposed`) for **Kafka** (KRaft/Connect/Schema Registry), **ZooKeeper**, **RabbitMQ** (+ Erlang OTP), **ActiveMQ/Artemis**, **Redpanda**, **NATS**, **Pulsar**, **Elasticsearch**, **OpenSearch**, **ClickHouse**, **Cassandra**, **Valkey**, **Memcached**, **etcd**, **Traefik**, **Kong**, **Caddy**, **Varnish**, **Vault**, **Consul**, **Keycloak**, **Jenkins**, **Spark/Flink**, and **Prometheus/Grafana/OTel** — backed by **30 backend EOL lifecycles** + optional live `--eol-sync-interval` refresh from `endoflife.date`.
  - **True In-Memory Loaded Reachability** (`internal/agent/reachability.go`): Passively reads Linux `/proc/<pid>/maps` & `/proc/<pid>/fd` (zero ptrace, zero mutation) to stamp `karon:loaded_in_memory=true`, surfacing **`CONFIRMED LOADED`** badges & **`Loaded in Memory`** filtering on Vulnerabilities.
  - **AI / LLM & Shadow AI Discovery + CycloneDX 1.5 ML-BOM** (`internal/agent/ai_runtime.go`): Detects **Ollama**, **vLLM**, **NVIDIA Triton**, **TGI**, **llama.cpp**, **LiteLLM**, **Qdrant**, **Milvus**, **Weaviate**, and **ChromaDB**; extracts served models & GPU bindings; emits `machine-learning-model` PURLs (`pkg:huggingface/...`); and flags unauthenticated LLM endpoints (`shadow-ai-exposed`) & unsafe `.pkl`/`.pt` weights (`unsafe-ml-pickle`).
  - **Agentless Managed Cloud PaaS & K8s `/version` EOL** (`internal/agent/cloud_paas.go`, `internal/agent/k8s_mapper.go`): Polls **AWS RDS/Aurora, MSK, ElastiCache, EKS** (`--aws-paas`), **GCP Cloud SQL, Memorystore, GKE** (`--gcp-paas`), and **Azure PostgreSQL, Cache for Redis, AKS** (`--azure-paas`), plus in-cluster Kubernetes `/version` control-plane EOL.
  - **SBOM Drift Diff Viewer & "Top-3 Fixes" Blast-Radius Impact Simulator** (`internal/server/sbom_diff.go`, `internal/server/impact_simulator.go`): `GET /api/v1/apps/{id}/sbom-diff` side-by-side library additions/removals/version bumps and `GET /api/v1/remediation/impact` ranking upgrades by CISA KEVs eliminated, Confirmed-Loaded CVEs, and live Attack Paths broken.
- **Documentation & Third-Party Guides**:
  - [Interactive Engineering & Integration Docs (GitHub Pages — 11 Guides)](https://karon.sh/?docs=getting-started)
  - [Third-Party Integrations Cookbook (Renovate, Claude/Copilot MCP, Slack, ServiceNow, DX, Backstage, Prometheus, SIEM)](./docs/INTEGRATIONS.md)
  - [Kubernetes & Helm Guide](./docs/KUBERNETES.md) · [Multi-Cloud & Serverless Guide](./docs/CLOUD_DEPLOYMENT.md) · [Roadmap & Backlog](./docs/ROADMAP.md)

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
| **Clean-Box Guide Verification** | `make test-guides` (`./scripts/verify-guides.sh`) | Spins up fresh ephemeral Alpine, Ubuntu, PostgreSQL 16, Helm, Sigstore Cosign, and GHCR Karon containers, runs the real commands from the Engineering Guides end-to-end, asserts outputs & signatures, and tears everything down cleanly. |
| **Fake Enterprise Production Lab ($0)** | `make mock-prod` · `make mock-prod-verify` · `make mock-prod-drift` | Full zero-cost Docker Compose production simulation (`testenv/mock-prod/`) with **ZERO `--seed-demo` data**: real **PostgreSQL 16**, **strict X.509 mTLS**, **Anchore Syft & Grype**, **Prometheus**, **Mock Slack/ServiceNow/DX Receiver** (`http://127.0.0.1:9099`), and 3 interconnected live services (CISA KEVs, AGPL license, expired + 7-day expiring TLS certs, Shadow IT, JDWP/root/secret posture findings, live Postgres/Redis TCP attack paths, and live drift injection). |
| **Docker Linux Lab** | `make docker-lab` | Real Alpine Linux containers + Anchore **Syft** (agent) + Anchore **Grype** (server). |
| **Local Kubernetes Cluster (`kind`)** | `make k8s-lab` | Boots a real local `kind` K8s cluster with our read-only `hostPID: true` DaemonSet (`testenv/k8s-lab.yaml`) discovering Node & Python pods via `/proc/<pid>/root` + Syft. |
| **Local Linux VM (`lima`)** | `make vm-lab` | Boots a real Ubuntu 24.04 Linux VM (`testenv/lima-vm.yaml`) with a backdated 2021 legacy service + hardened least-privilege `karon-agent` systemd unit (`CPUQuota=10%`, `MemoryMax=128M`). |
| **Local IBM Z Mainframe Lab** | `make mainframe-lab` | Runs a real `linux/s390x` Ubuntu IBM Z container via Docker QEMU emulation compiling & running a real native `s390x` **COBOL daemon** (`ledger-daemon`, auto-detected via `debug/elf` / `/proc/<pid>/maps` → `libcob.so.4`) + a local IBM z/OSMF REST API emulator (`testenv/mainframe-lab/`) streaming live `ibm-z` and `ibm-zos` LPAR snapshots. |

---

## Production Safety & Measured Footprint

`karon-agent` is engineered to be safe on critical legacy VMs, production Kubernetes nodes, and mainframes:

- **Strictly read-only & secret-redacted**: Never mutates application files, never attaches debuggers, and never signals target workloads. Automatically scrubs passwords, API keys, bearer tokens, JVM `-D...Password=` flags, and DB URL credentials from captured process command lines **before** snapshots leave the host.
- **Enterprise PKI, mTLS & resilient transport**: Supports custom corporate CAs and client certificates (`tls.ca_cert`, `tls.client_cert`, `tls.client_key` / `KARON_CA_CERT`), with exponential-backoff retry on transient network/5xx/429 errors.
- **Hardened server & fleet scale**: Constant-time Bearer token auth (`KARON_API_KEY` for ingestion + optional `KARON_READ_API_KEY` for read APIs/`/metrics`), explicit opt-in CORS (`KARON_CORS_ORIGIN`), 64 MiB gzip-bomb cap, `/vulnerabilities/sync` rate limiting, SHA-256 SBOM snapshot deduplication, batched O(1) SQLite queries, and automatic ephemeral pod/host TTL pruning (`KARON_POD_TTL`, `KARON_HOST_TTL`, `KARON_SNAPSHOT_RETENTION`).
- **Hardened least-privilege systemd unit** ([deploy/systemd/karon-agent.service](./deploy/systemd/karon-agent.service)): Runs as unprivileged user `karon` with `ProtectSystem=strict`, `NoNewPrivileges=true`, `Nice=19`, `IOSchedulingClass=idle`, `CPUQuota=10%`, and `MemoryMax=128M`.
- **Bounded runtime resources**: Enforces `GOMAXPROCS(1)`, `debug.FreeOSMemory()` after each sweep, `±15%` fleet jitter, `16 MiB` manifest read caps, and `nice -n 19` when invoking Syft.
- **Measured real-world footprint**:
  - **Linux VM (`systemd`)**: `4.8 MiB` idle RAM (`9.7 MiB` peak), `108 ms` CPU total (`2–5 ms` per sweep across 1,000+ OS packages).
  - **IBM Z `s390x` (QEMU emulated)**: `5 ms` per sweep inspecting a compiled COBOL daemon + 138 `dpkg` packages (`14 ms` for agentless z/OSMF LPAR poll).
  - **Docker / K8s with Syft active**: `0.00%` idle CPU, `6–9 MiB` RAM.

---

## Production & Cloud Demo Deployment

### 1-Click Live Demo on Render (Free Docker Tier)
Deploys the integrated Landing Page (`/`), Live Dashboard (`/app`), Go REST API, SQLite, and OSV.dev CVE enrichment with sample enterprise data (Kubernetes, VMware, Docker, bare metal, and IBM z/OS mainframe) pre-seeded (`render.yaml`):

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/karon-sh/karon)

### Deploy on Fly.io (`fly.toml`)
```bash
fly launch --copy-config --no-deploy
fly deploy
```

### Public Docker Images (Multi-Arch `amd64` + `arm64`)

Pre-built public container images are published automatically to GitHub Container Registry:

```bash
# Run central karon-server (Web UI + SQLite + Anchore Grype) in 1 command:
docker run -d --name karon-server -p 8080:8080 -e KARON_SEED_DEMO=true -e KARON_ENABLE_GRYPE=true \
  ghcr.io/karon-sh/karon-server:latest

# Run read-only karon-agent (with Anchore Syft) against a host or cloud control plane:
docker pull ghcr.io/karon-sh/karon-agent:latest
```

### Deployment Guides (Kubernetes & All Major Clouds)

- **Kubernetes Guide (EKS · GKE · AKS · OpenShift · kind)**: [docs/KUBERNETES.md](./docs/KUBERNETES.md) — covers `deploy/k8s/server.yaml`, `deploy/k8s/daemonset.yaml`, `hostPID` vs sidecar mode (GKE Autopilot / Fargate), and OpenShift SCCs.
- **Multi-Cloud, Serverless & Hybrid Guide**: [docs/CLOUD_DEPLOYMENT.md](./docs/CLOUD_DEPLOYMENT.md) — covers **AWS** (EKS, ECS, EC2, **AWS Lambda**), **GCP** (GKE, **Cloud Functions & Cloud Run**, GCE), **Azure** (AKS, Container Apps, **Azure Functions**, VMs), **VMware vCenter/ESXi**, **IBM AIX**, and **IBM Z**, with ready-to-use samples in [`deploy/cloud/`](./deploy/cloud/).

### Self-Hosted Infrastructure & Enterprise OS Matrix

| Target OS / Platform | Deployment Mode | Command / Artifact |
| :--- | :--- | :--- |
| **Kubernetes (EKS · GKE · AKS · OpenShift)** | Read-only `hostPID` DaemonSet or Sidecar | `deploy/k8s/server.yaml` + `deploy/k8s/daemonset.yaml` (`ghcr.io/karon-sh/karon-agent:latest`) |
| **AWS Lambda** *(Serverless)* | **Agentless** SigV4 `ListFunctions` collector | `karon-agent --aws-lambda-only --aws-region=eu-west-2` (`deploy/cloud/aws-lambda-cronjob.yaml`) |
| **GCP Cloud Functions & Cloud Run** *(Serverless)* | **Agentless** REST collector (Workload Identity) | `karon-agent --gcp-only --gcp-project=... --gcp-region=europe-west2` (`deploy/cloud/gcp-serverless-cronjob.yaml`) |
| **Azure Functions & App Service** *(Serverless)* | **Agentless** ARM collector (Managed Identity) | `karon-agent --azure-only --azure-subscription=...` (`deploy/cloud/azure-functions-cronjob.yaml`) |
| **RHEL 7/8/9, Oracle Linux 7/8/9, SLES 12/15, Ubuntu 18.04+, Debian, Alpine** | Static zero-CGO binary (`systemd` / `cron` / Ansible) | `scripts/install-agent.sh` or `karon-agent-linux-{amd64,arm64,s390x,ppc64le}` |
| **VMware ESXi (6.0–8.0) & vCenter (6.5–8.0)** | **Agentless** read-only vSphere REST API | `karon-agent --vcenter-only --vcenter-url=https://vcenter...` |
| **IBM AIX 7.2 / 7.3 (`ppc64`)** | Native Go binary (`oslevel` + `lslpp -Lc`) | `karon-agent-aix-ppc64` (`make build-aix`) |
| **IBM Z / LinuxONE / z/VM (`s390x`)** | Static `s390x` binary (`/proc/sysinfo` + ELF COBOL) | `karon-agent-linux-s390x` |
| **Classic IBM z/OS (CICS, COBOL, Db2, MQ)** | **Agentless** read-only z/OSMF / Zowe REST API | `karon-agent --zosmf-only --zosmf-url=https://zosmf...:10443` |
| **Ultra-Legacy Linux (Kernel 2.6: SLES 10, openSUSE 11.1, RHEL 5/6) & AIX 7.1** | **Agentless SSH** or POSIX `/bin/sh` probe | `scripts/karon-legacy-probe.sh` |

- **Legacy Bare Metal / VMware VMs (RHEL 7/8/9, Oracle Linux 7/8/9, SLES 12/15, Ubuntu 18.04+, no git/Go/Docker/Syft required)**:
  - **One-line install** (auto-detects `amd64`/`arm64`/`s390x`/`ppc64le` and `systemd` vs zero-daemon `cron` mode):
    ```bash
    curl -fsSL https://raw.githubusercontent.com/karon-sh/karon/main/scripts/install-agent.sh | \
      sudo KARON_SERVER_URL="https://karon.internal:8080" KARON_APP_NAME="warehouse-erp" KARON_ENV="prod" sh
    ```
  - **Air-gapped / manual binary**: Download the pre-built static binary (`karon-agent-linux-{amd64,arm64,s390x,ppc64le}` or `karon-agent-aix-ppc64`) from [GitHub Releases](https://github.com/karon-sh/karon/releases/latest) (or build from source with `make build-linux build-aix`).
  - **Fleet rollout across 100s of VMs**: `ansible-playbook -i inventory.ini deploy/ansible/karon-agent.yml -e karon_server_url=https://karon.internal`.
  - **VMware golden images**: Cloud-init ([deploy/vmware/cloud-init-karon.yaml](./deploy/vmware/cloud-init-karon.yaml)) and Packer template ([deploy/vmware/karon-vmware.pkr.hcl](./deploy/vmware/karon-vmware.pkr.hcl)).
- **VMware ESXi & vCenter Hypervisor Fleets (Agentless — zero software on ESXi)**:
  ```bash
  karon-agent --vcenter-only --vcenter-url=https://vcenter-dc1.corp.internal \
    --vcenter-user="karon-ro@vsphere.local" --vcenter-password="..." --vcenter-insecure \
    --server=https://karon.internal:8080
  ```
- **IBM AIX 7.2 / 7.3 & Ultra-Legacy Kernel 2.6 / AIX 7.1**:
  - **AIX 7.2+**: Run `karon-agent-aix-ppc64` directly (`oslevel -s` + `lslpp -Lc` SBOM).
  - **SLES 10 / openSUSE 11.1 / RHEL 5-6 / AIX 7.1 (100% agentless over SSH)**:
    ```bash
    ssh readonly@sles10-host 'KARON_APP_NAME=legacy-erp KARON_ENV=prod sh -s -- --dry-run' \
      < scripts/karon-legacy-probe.sh \
      | curl -fsSL -X POST -H "Content-Type: application/json" --data-binary @- \
        https://karon.internal:8080/api/v1/snapshots
    ```
- **IBM Z Mainframes (`s390x` Linux on Z & Classic IBM z/OS)**:
  - **Linux on IBM Z / LinuxONE / z/VM**: Run the static `karon-agent-linux-s390x` binary (`install-agent.sh` auto-detects `s390x`, reads `/proc/sysinfo`, and detects compiled GnuCOBOL / Micro Focus / IBM COBOL binaries automatically).
  - **Classic IBM z/OS (CICS, COBOL, Db2, IBM MQ, WebSphere Liberty)**: Run agentless from any Linux/K8s host via IBM z/OSMF or Open Mainframe Zowe REST APIs (zero mainframe agent install, zero LPAR MIPS impact):
    ```bash
    karon-agent --zosmf-only --zosmf-url=https://zosmf.corp.internal:10443 \
      --server=https://karon.internal:8080 --app=core-ledger-cics --env=prod
    ```
- **Kubernetes DaemonSet**: `kubectl apply -f https://raw.githubusercontent.com/karon-sh/karon/main/deploy/k8s/daemonset.yaml` (runs with `hostPID: true`, read-only root filesystem, and ConfigMap config).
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
