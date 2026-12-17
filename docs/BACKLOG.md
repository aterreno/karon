---
title: Karon — Founder & Engineering Backlog
tags:
  - karon
  - backlog
  - roadmap
  - gtm
status: active
release: v2.0.0
updated: 2026-12-17
---

# Karon — Dual Backlog (Obsidian Edition)

> [!info] Live Production & Launch Surface
> - **Homepage, Docs & Installers**: <https://karon.sh> (`install.sh`, `install.ps1`, `legacy-probe.sh`)
> - **Live Interactive Console**: <https://demo.karon.sh/>
> - **GitHub Org & Releases**: <https://github.com/karon-sh/karon> (`v2.0.0`, Cosign-signed binaries/images/OCI Helm chart + CycloneDX 1.5 SBOM) · Homebrew Tap: <https://github.com/karon-sh/homebrew-tap> · Public Multi-Cloud Lab: <https://github.com/karon-sh/karon-cloud-lab>
> - **Public GHCR Packages**: `ghcr.io/karon-sh/karon-server`, `ghcr.io/karon-sh/karon-agent`, `oci://ghcr.io/karon-sh/charts/karon`
> - **Social & Brand Channels**: YouTube <https://www.youtube.com/@karon-sh> (Public demo: <https://youtu.be/n-Yz0zpFmKU> · Live 3-Cloud+Mainframe Proof [Unlisted]: <https://youtu.be/EqBP8YD4Zaw>) · LinkedIn <https://www.linkedin.com/company/karon-sh/> · X <https://x.com/get_karon_sh> · Email: `hello@karon.sh` / `security@karon.sh`

> [!tip] How to Use This File in Obsidian
> - Works out of the box with **Obsidian Checkboxes**, **Obsidian Tasks** (`⏫` High, `🔼` Medium, `🔽` Low), and **Dataview** tag queries (`#founder` vs `#agent`).
> - **Part 1** is everything requiring your human click, brand decision, or stakeholder outreach.
> - **Part 2** is the queued engineering backlog you can hand back to your coding agent anytime (e.g., *"pick up the top 3 `#v1-3` items from `docs/BACKLOG.md`"*).

---

## Part 1 — Founder Checklist (Your Queue) `#founder`

### 1. Quick 2-Minute GitHub Org & Repo Polish `#github` `#founder`

- [x] **Enable GitHub Discussions** on `karon-sh/karon` → *Settings → General → Features → Discussions* (the **"Join Karon Cloud Early Access"** button on <https://karon.sh> links directly to `/discussions`) ⏫ #founder #github
- [x] **Update Repo "About" URL** on `karon-sh/karon` → click the gear icon next to *About* and change Website from `https://karon-sh.github.io/karon/` to `https://karon.sh` (and add topics: `sbom`, `cyclonedx`, `cve`, `ebpf`, `kubernetes`, `security`, `mainframe`, `devsecops`, `dora`) ⏫ #founder #github
- [x] **Upload GitHub Org Avatar** → `karon-sh` Organization *Settings → Profile* → upload `karon-avatar-1024x1024.png` from your local brand kit ⏫ #founder #github #brand
- [x] **Upload GitHub Social Preview** → `karon-sh/karon` *Settings → General → Social preview* → upload `karon-github-social-preview-1280x640.png` (so links shared in Slack, LinkedIn, X, and Teams render the crisp 1280×640 brand card) ⏫ #founder #github #brand
- [x] **Create `karon-sh/homebrew-tap` repo** and copy [`deploy/homebrew/karon-agent.rb`](../deploy/homebrew/karon-agent.rb) into `Formula/karon-agent.rb` so macOS & Linux users can run `brew install karon-sh/tap/karon-agent` 🔼 #founder #github #distribution

### 2. Brand, YouTube & Social Launch `#youtube` `#brand` `#gtm` `#founder`

- [x] **Create YouTube Channel** (`@karon-sh` / `karon.sh`) and upload channel avatar (`karon-avatar-1024x1024.png`) + TV/desktop/mobile safe-zone banner (`karon-youtube-banner-2560x1440.png`) ⏫ #founder #youtube #brand
- [x] **Review & Upload 1080p Demo Video** (`karon-demo-1080p.mp4`), custom thumbnail (`karon-youtube-thumbnail.jpg`), closed captions (`karon-demo.srt`), and description/chapters from `YOUTUBE_UPLOAD_KIT.md` *(published **Public** at <https://youtu.be/n-Yz0zpFmKU>)* ⏫ #founder #youtube #gtm
- [x] *(Optional — Personal Voice Upgrade)* **Clone your own voice in ElevenLabs** (*Voices → Add a new voice → Instant Voice Clone* using 1–3 mins of clean speech), paste the Voice ID into `ELEVENLABS_VOICE_ID`, and re-render `karon-demo-1080p.mp4` in your own authentic voice #founder #youtube #brand 🔼 ✅ 2026-12-16
- [ ] *(Optional — Talking-Head Intro/Outro)* Test **HeyGen** (using your ElevenLabs voice + 2-minute webcam clip) for a 15-second founder intro/outro on future release videos 🔽 #founder #youtube
- [x] **Claim Social Handles & Upload Brand Banners** *(cross-linked across GitHub, YouTube, LinkedIn & X)*:
  - [x] LinkedIn company page (<https://www.linkedin.com/company/karon-sh/>) + `karon-linkedin-banner-1128x191.png` & avatar 🔼 #founder #brand #gtm
  - [x] X/Twitter (<https://x.com/get_karon_sh>) + `karon-x-header-1500x500.png` & avatar 🔼 #founder #brand #gtm
- [ ] **Draft & Publish Launch Posts**:
  - [x] LinkedIn launch post published on **Karon** Company Page (<https://www.linkedin.com/feed/update/urn:li:share:7539021155924348928>) + Day 2 3-Cloud/Mainframe proof update (<https://www.linkedin.com/feed/update/urn:li:ugcPost:7539293593639833603>) 🔼 #founder #gtm
  - [x] X launch post published & pinned on **`@get_karon_sh`** (<https://x.com/get_karon_sh/status/2133257441336832134>) + Day 2 3-Cloud/Mainframe proof update (<https://x.com/get_karon_sh/status/2133526490352603172>) 🔼 #founder #gtm
  - [ ] *Show HN* post (`Show HN: Karon – Open-source runtime, SBOM & CVE atlas from K8s to IBM Z`) 📅 2026-12-17 🔼 #founder #gtm
  - [ ] Reddit `r/devops`, `r/kubernetes`, `r/netsec` walkthrough post 📅 2026-12-17 🔽 #founder #gtm

### 3. Internal CISO / CIO / CTO Pilot Prep `#pilot` `#founder`

- [ ] **Review Executive & Security Pack** before sharing internally:
  - [`docs/EXECUTIVE_BRIEF.md`](./EXECUTIVE_BRIEF.md) (1-page CISO/CTO overview)
  - [`SECURITY.md`](../SECURITY.md) (read-only guarantee, mTLS, RBAC, Cosign supply-chain verification)
  - Live Console <https://demo.karon.sh/> (try **RBAC Role Preview** dropdown + **Boardroom Brief** PDF/HTML export) ⏫ #founder #pilot
- [ ] **Select 2 Low-Friction Pilot Targets** for a 10-minute read-only proof:
  - 1 non-prod Linux/VMware host (`karon-agent --once --dry-run` — zero writes, zero network egress)
  - 1 staging Kubernetes cluster (`helm install karon oci://ghcr.io/karon-sh/charts/karon`) ⏫ #founder #pilot
- [ ] **Validate Internal 3rd-Party Integration Priorities** with platform/security leads (confirm which of Slack, ServiceNow CMDB, GetDX, Google Workspace / Entra ID SSO to connect first in pilot) 🔼 #founder #pilot

### 4. Commercial / Karon Cloud & Legal Foundations `#cloud` `#gtm` `#founder`

- [x] **Set up `hello@karon.sh` & `security@karon.sh` email forwarding** in Namecheap (or Cloudflare Email Routing) pointing to your personal/founder inbox ⏫ #founder #cloud
- [x] **Create a "Karon Cloud Early Access" pinned post** in GitHub Discussions to capture design partners & enterprise feature requests before writing multi-tenant billing code 🔼 #founder #cloud #gtm
- [ ] **Decide Commercial Licensing & Entity Structure** once 3–5 external teams express Cloud/Enterprise interest (keep `karon-sh/karon` Apache-2.0 Open Core; keep private `karon-sh/karon-cloud` repo for multi-tenant SaaS control plane, Stripe billing, & enterprise SSO/SCIM; check UK trademark / Ltd registration) 🔽 #founder #cloud

---

## Part 2 — Agent / Engineering Backlog (AI Queue) `#agent`

> [!todo] Ready to Hand Off
> Any item below can be executed end-to-end (design → Go/React code → unit/race/Vitest/E2E tests → docs → CI) on demand.

### Milestone `v1.3.0` — Autonomous Ops & Runtime Supply Chain `#v1-3` `#agent`

- [x] **Container Image Signature & Mutable Tag Detection** — flag Kubernetes pods and Docker containers running `:latest` / mutable tags, missing `sha256@digest` pins, or failing optional Cosign/SLSA attestation verification in **Runtime Hardening** & **Policy Engine** (`no-mutable-container-tags`) ⏫ #agent #v1-3 #security ✅ 2026-12-17
- [x] **Scheduled Background Syncs with Postgres HA Advisory Locks** — add `--dx-sync-interval` and `--servicenow-sync-interval` server flags using `pg_try_advisory_lock` so multi-replica HA deployments never double-push catalog updates or duplicate ServiceNow incidents ⏫ #agent #v1-3 #backend ✅ 2026-12-17
- [x] **Real-Time Drift & Expiry Alerting (Slack + Generic Webhook)** — push immediate alerts on newly discovered Shadow/Unmapped workloads, expiring TLS certificates (`≤ 14 days`), expiring agent mTLS client certs (`≤ 30 days`), and newly-introduced CISA KEV vulnerabilities with deduplication cooldowns (`--alert-cooldown`) ⏫ #agent #v1-3 #integrations ✅ 2026-12-17
- [x] **Bidirectional ServiceNow CMDB Sync** — pull authoritative `team`, `owner`, `business_unit`, and `criticality` metadata back from ServiceNow CMDB into Karon apps, and auto-close Karon-opened ServiceNow incidents when a CVE disappears from the latest live runtime snapshot 🔼 #agent #v1-3 #integrations ✅ 2026-12-17
- [x] **Automated Homebrew Tap Publisher** — add a release workflow step (`.github/workflows/release.yml` + `scripts/update-homebrew-formula.sh`) that computes SHA-256 checksums for macOS/Linux binaries on `v*` tag pushes and pushes the updated formula to `karon-sh/homebrew-tap` 🔼 #agent #v1-3 #release ✅ 2026-12-17

### Milestone `v1.4.0` — Deep Network Topology & Ecosystem Scale `#v1-4` `#agent`

- [x] **Kubernetes `Service` / `Ingress` → Backing Pod Topology Resolution** — enrich `downstream_targets` in **Org Topology Map** by resolving K8s ClusterIPs, Endpoints, and Ingress backends to target workload Services/Apps (`internal/agent/k8s_mapper.go`, `internal/server/topology.go`, Helm/K8s read-only RBAC) ⏫ #agent #v1-4 #topology ✅ 2026-12-17
- [x] **Optional Short-Lived Connection Capture (eBPF / `conntrack` Read-Only Mode)** — add an opt-in Linux collector flag (`--net-conntrack` / `KARON_NET_CONNTRACK`) reading `/proc/net/nf_conntrack` with strict 4 MiB / 100-flow caps to catch bursty HTTP/gRPC/DB calls between polling intervals while preserving zero-impact CPU/RAM caps 🔼 #agent #v1-4 #agent-core ✅ 2026-12-17
- [x] **Additional Enterprise Connectors (PagerDuty, Jira, Microsoft Teams)** — reuse Karon's SSRF-protected outbound client and per-team routing to support Microsoft Teams Adaptive Cards 1.4, idempotent Jira remediation epics with embedded Renovate/Copilot/Claude fix prompts, and PagerDuty Events API v2 KEV escalation (`internal/server/connectors.go`) 🔼 #agent #v1-4 #integrations ✅ 2026-12-17
- [x] **Interactive Topology Graph Enhancements** — add edge filtering by protocol (`postgres`, `redis`, `kafka`, `https`), blast-radius highlight mode (click a DB/queue node to highlight every upstream app depending on it), and SVG/PNG architecture diagram export 🔼 #agent #v1-4 #ui ✅ 2026-12-17
- [x] **Live Demo Video Auto-Refresh Script** — commit a parameterized Playwright demo recorder (`scripts/record-demo.mjs` + `make record-demo`, zero secrets) so future releases can re-shoot Retina screenshots & walkthrough video clips reproducibly against `mock-prod` 🔽 #agent #v1-4 #docs ✅ 2026-12-17

### Milestone `v2.0` — Commercial Open-Core & Karon Cloud Foundations `#v2-0` `#cloud` `#agent`

- [x] **Multi-Tenant `tenant_id` Scoping & Postgres Row-Level Security (RLS) Interfaces** — introduce clean tenant context plumbing (`WithTenant`/`TenantFromContext`/`TenantResolver`, `tenant_id` migrations, `GeneratePostgresRLSDDL`, `--enable-postgres-rls`) in `internal/server/tenant.go` (defaulting to single-tenant `default` in OSS) so a private `karon-sh/karon-cloud` control plane can import the OSS core as a Go module with zero forks ⏫ #agent #v2-0 #cloud ✅ 2026-12-17
- [x] **1-Click Agent Enrollment Tokens & Automated mTLS Certificate Rotation** — short-lived bootstrap join tokens (`POST /api/v1/enrollment/tokens`, `karon-agent --enroll-token ...`) that mint host-scoped ECDSA client certs from an internal CA and hot-rotate them via `GetClientCertificate` before expiry with zero restarts ⏫ #agent #v2-0 #security #cloud ✅ 2026-12-17
- [x] **Multi-Enclave Hub-and-Spoke Federation** — allow air-gapped or segmented enclaves (PCI CDE, mainframe DMZ, regional clouds) to run a local Karon relay (`--hub-url`, `--hub-enclave-id`, `--hub-signing-secret`) shipping gzipped, HMAC-SHA256-signed delta rollups to a central corporate hub (`POST /api/v1/federation/rollup`, `GET /api/v1/federation/enclaves`) 🔼 #agent #v2-0 #architecture ✅ 2026-12-17
- [x] **Enterprise SCIM & Dynamic Group-to-RBAC Sync** — RFC 7643/7644 SCIM 2.0 `/scim/v2/Users` & `/scim/v2/Groups` (`--scim-token`) mapping Entra ID / Okta / Google Workspace groups dynamically to Karon `admin`, `security_auditor`, and `team:<slug>` roles with instant deprovisioning (`active: false` → immediate 403 revocation) 🔼 #agent #v2-0 #security ✅ 2026-12-17
- [x] **Agent Telemetry Overhead Benchmarks in CI** — automated nightly benchmark workflow (`.github/workflows/nightly-bench.yml`, `make bench-budget`) asserting `karon-agent` stays `< 25 MB` heap delta and `< 1%` CPU on 500-process sweeps and testing `karon-server` at 10,000 simulated hosts on PostgreSQL 16 🔽 #agent #v2-0 #perf ✅ 2026-12-17

### Milestone `v2.1` — First-Class Backend Infrastructure, Brokers, Datastores & Full EOL Radar `#v2-1` `#agent`

- [x] **First-Class Brokers, Streaming & Search/Analytics Detectors** — dedicated runtime & version extraction (zero-CGO passive JAR/binary/config inspection) for **Apache Kafka** (broker version from `kafka_*.jar`, KRaft vs ZooKeeper, Kafka Connect, Schema Registry), **ZooKeeper**, **Redpanda**, **NATS**, **Apache Pulsar**, **RabbitMQ** (exact version + Erlang OTP), **ActiveMQ / Artemis**, **Elasticsearch**, **OpenSearch**, **ClickHouse**, **Cassandra**, **Valkey**, **Memcached**, **etcd**, **Traefik**, **Kong**, **Caddy**, **Varnish**, **HashiCorp Vault**, **Consul**, **Keycloak**, **Jenkins**, **Apache Spark / Flink / Airflow**, and **Prometheus / Grafana / OTel Collector** (`internal/agent/backend_infra.go`) ⏫ #agent #v2-1 #agent-core ✅ 2026-12-17
- [x] **Full Backend Infrastructure EOL Catalog (`endoflife.date` Parity + Live Sync)** — add offline-first EOL lifecycles for `postgres`, `mysql`, `mariadb`, `mongodb`, `redis`, `valkey`, `kafka`, `rabbitmq`, `activemq`, `elasticsearch`, `opensearch`, `cassandra`, `clickhouse`, `memcached`, `etcd`, `haproxy`, `envoy`, `apache`, `traefik`, `kong`, `vault`, `consul`, `keycloak`, `jenkins`, `zookeeper`, `nats`, `grafana`, `prometheus`, `kubernetes` + optional background refresh (`--eol-sync-interval`) from `endoflife.date` API with offline fallback (`internal/server/eol.go`) ⏫ #agent #v2-1 #backend ✅ 2026-12-17
- [x] **Backend Infrastructure Runtime Hardening Checks** — passive checks flagging plaintext Kafka `:9092` (`kafka-plaintext`), unauthenticated Elasticsearch/OpenSearch (`search-unauthenticated`), exposed ZooKeeper `:2181`, exposed `etcd` `:2379`, Vault `-dev`, Consul `:8500`, and exposed RabbitMQ management `:15672` (`infra-control-exposed`) ⏫ #agent #v2-1 #security ✅ 2026-12-17

### Milestone `v2.2` — In-Memory Reachability, AI/LLM Shadow AI Discovery & Managed Cloud PaaS `#v2-2` `#agent`

- [x] **True Runtime Reachability ("In-Memory Loaded" Verification)** — passively inspect Linux `/proc/<pid>/maps` & `/proc/<pid>/fd` (read-only, bounded) to flag which SBOM `.jar`/`.so`/`.node`/`.py` artifacts are actually loaded/open in live process memory (`loaded_in_memory: true`), surfacing **Confirmed Loaded** badges & filter on Vulnerabilities to cut CVE noise by 60–80% ⏫ #agent #v2-2 #security ✅ 2026-12-17
- [x] **AI / LLM & Shadow AI Runtime Discovery + ML-BOM** — detect live AI inference engines & vector datastores (**vLLM**, **Ollama**, **NVIDIA Triton**, **TGI**, **llama.cpp**, **LiteLLM**, **Qdrant**, **Milvus**, **Weaviate**, **ChromaDB**), passively extract loaded model IDs (`--model`, GGUF/safetensors), GPU bindings (`/dev/nvidia*`), flag unauthenticated exposed LLM endpoints (`:11434`, `:8000`) & unsafe `.pkl`/`.pt` pickle artifacts, and emit CycloneDX 1.5 ML-BOM components ⏫ #agent #v2-2 #ai-security ✅ 2026-12-17
- [x] **Agentless Managed Cloud Data Services & K8s Control-Plane EOL** — extend AWS/GCP/Azure collectors with agentless discovery of **AWS RDS/Aurora, MSK, ElastiCache, EKS**, **GCP Cloud SQL, Memorystore, GKE**, and **Azure SQL, Cache for Redis, AKS** (exact engine/cluster versions + EOL radar + public exposure), plus in-cluster K8s API `/version` & core add-on (`ingress-nginx`, `coredns`, `cert-manager`) EOL detection ⏫ #agent #v2-2 #cloud ✅ 2026-12-17

### Milestone `v2.3` — SBOM Drift Diff Viewer, "Top-3 Fixes" Impact Simulator & Release Polish `#v2-3` `#agent`

- [x] **SBOM Drift Diff Viewer & "Top-3 Fixes" Blast-Radius Impact Simulator** — add `GET /api/v1/apps/{id}/sbom-diff` (side-by-side library additions/removals/version bumps across sweeps) and `GET /api/v1/remediation/impact` ("Fixing these top N packages eliminates X% of CISA KEVs and breaks Y/Z live Attack Paths") wired cleanly into the React Web Console 🔼 #agent #v2-3 #ui ✅ 2026-12-17
- [x] **Cut Official `v2.0.0` (or `v1.3.0`) Signed Release** — bump version metadata, finalize `CHANGELOG.md`, verify `make test && make build && ./scripts/e2e-local.sh`, and push annotated release tag (Cosign-signed binaries, GHCR images, OCI Helm chart, automated Homebrew tap sync) 🔼 #agent #v2-3 #release ✅ 2026-12-17

---

## Part 3 — Recently Completed (`v1.0` – `v1.2.x`) `#done`

- [x] **Core Cross-Platform Discovery Engine** — Linux (`amd64`/`arm64`/`s390x`/`ppc64le`), macOS, Windows, IBM AIX (`oslevel`/`lslpp`), VMware vCenter/ESXi agentless collector, IBM z/OS z/OSMF + compiled COBOL ELF/maps detector, and AWS/GCP/Azure serverless collectors ✅
- [x] **SBOM, CVE, KEV, EPSS, Reachability & VEX** — CycloneDX 1.5 PURL extraction across top 10+ languages + frontend JS bundles, Anchore Grype + OSV.dev + CISA KEV + FIRST EPSS enrichment, reachability analysis, VEX triage & revoke audit log ✅
- [x] **Hardening, Licensing, Compliance & AI Auto-Fix** — 10-check Runtime Hardening, SPDX/copyleft License Risk, Policy-as-Code CI/CD gate (`.github/actions/policy-gate`), DORA / PCI-DSS / NIST / Executive Brief packs, Renovate + Claude/Copilot Fix Kit ✅
- [x] **Integrations & Production Storage** — Slack, ServiceNow CMDB/Incidents, GetDX catalog export, Google/Entra/Okta/Keycloak/Auth0 OIDC SSO + 3-tier RBAC, PostgreSQL 16 + SQLite parity, strict mTLS, Prometheus metrics, and 18-container `mock-prod` estate ✅
- [x] **`v1.1.0` 3-Wave Red-Team Security Hardening** — Agent LPE elimination, CSRF/SSRF/RBAC/Postgres 16 parity fixes, zero Go/npm CVEs, 14/14 clean-box guide verifications ✅
- [x] **`v1.2.0` `karon.sh` Launch & `karon-sh` GitHub Org Migration** — Custom domain `https://karon.sh` (GitHub Pages HTTPS + direct `install.sh`/`install.ps1`/`legacy-probe.sh`), `https://demo.karon.sh/` direct console root, Cosign-signed OCI Helm chart (`oci://ghcr.io/karon-sh/charts/karon`), public GHCR images, studio 1080p demo video, and Banana brand kit ✅
- [x] **UX & Brand Polish (`v1.2.x`)** — Browser Back/Forward URL history (`?tab=...&app=...` shareable deep links), `← karon.sh` header button on `demo.karon.sh`, favicon + `og:image` social metadata, Helm `Chart.yaml` icon, and this Obsidian Dual Backlog ✅
- [x] **`v1.2.1` Live Multi-Cloud, Mainframe & Polyglot Verification + Field Hardening** — Built & published [`karon-sh/karon-cloud-lab`](https://github.com/karon-sh/karon-cloud-lab) (15 live hosts across AWS, GCP, Managed GKE, Azure, Windows IIS, RHEL 9 SELinux, IBM Z `s390x` COBOL, IBM z/OS 2.4, and 21 real runtimes — zero demo data), caught & shipped 9 real-world fixes (`v1.2.1`, Cosign-signed binaries/images/OCI Helm chart + updated Homebrew tap), and uploaded 1080p live proof walkthrough (<https://youtu.be/EqBP8YD4Zaw>) ✅ 2026-12-17
