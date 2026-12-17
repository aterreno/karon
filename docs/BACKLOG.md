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
> - **Homepage, 11 Engineering Guides & Installers**: <https://karon.sh> (`install.sh`, `install.ps1`, `legacy-probe.sh`)
> - **Live Interactive Console**: <https://demo.karon.sh/>
> - **GitHub Org & Releases**: <https://github.com/karon-sh/karon> (`v2.0.0`, Cosign-signed binaries/packages/images/OCI Helm chart + CycloneDX 1.5 SBOM) · Homebrew Tap: <https://github.com/karon-sh/homebrew-tap> (`v2.0.0`) · Public Multi-Cloud Lab: <https://github.com/karon-sh/karon-cloud-lab>
> - **Public GHCR Packages**: `ghcr.io/karon-sh/karon-server:2.0.0`, `ghcr.io/karon-sh/karon-agent:2.0.0`, `oci://ghcr.io/karon-sh/charts/karon`
> - **Social & Brand Channels**: YouTube <https://www.youtube.com/@karon-sh> (Public demo: <https://youtu.be/n-Yz0zpFmKU> · Live 3-Cloud+Mainframe Proof [Public, AI-Voiced]: <https://youtu.be/ekjd72LrMoQ>) · LinkedIn <https://www.linkedin.com/company/karon-sh/> · X <https://x.com/get_karon_sh> (`23 Following`) · Email: `hello@karon.sh` / `security@karon.sh`

> [!tip] Versioning & Release Discipline
> - Now that `v2.0.0` is live, stick strictly to disciplined **patch (`v2.0.1`, `v2.0.2`)** and **minor (`v2.1.0`, `v2.2.0`)** releases — reserve major bumps exclusively for breaking schema/API changes.
> - **Part 1** is everything requiring your human click, live cloud test approval, or stakeholder outreach.
> - **Part 2** is the queued engineering backlog you can hand back to your coding agent anytime (e.g., *"pick up `v2.0.1` or `v2.1.0` from `docs/BACKLOG.md`"*).

---

## Part 1 — Founder Checklist (Your Queue) `#founder`

### 1. Tomorrow's Live `v2.0.0` Multi-Cloud Proof & Public Launch `#cloud` `#gtm` `#founder`

- [ ] **Run Live `v2.0.0` 3-Cloud Proof (`karon-cloud-lab`)** — tear up AWS + GCP/GKE + Azure (`make up-aws`, `make up-gcp ENABLE_GKE=true`, `make deploy-gke`, `make up-azure`, `make verify-aws`, `make trigger-drift`), visually confirm Kafka/ES EOL, Ollama/vLLM ML-BOM, `CONFIRMED LOADED` Log4Shell, Top-3 Fixes, and SBOM Drift Diff live, then tear down back to `$0.00/hr` 📅 2026-12-18 ⏫ #founder #cloud
- [ ] **Add `HOMEBREW_TAP_TOKEN` Repo Secret** on `karon-sh/karon` (*Settings → Secrets → Actions*, PAT with `contents:write` on `karon-sh/homebrew-tap`) so future `v2.0.x`/`v2.1.x` tag releases auto-sync `Formula/karon-agent.rb` hands-free 🔼 #founder #github #release
- [ ] **Publish Public Launch Posts (once `v2.0.0` cloud proof is verified)**:
  - [x] LinkedIn launch post published on **Karon** Company Page (<https://www.linkedin.com/feed/update/urn:li:share:7539021155924348928>) + Day 2 AI-voiced 3-Cloud/Mainframe proof update (<https://www.linkedin.com/feed/update/urn:li:share:7539402729757216769>) 🔼 #founder #gtm
  - [x] X launch post published & pinned on **`@get_karon_sh`** (<https://x.com/get_karon_sh/status/2133257441336832134>) + Day 2 AI-voiced proof update (<https://x.com/get_karon_sh/status/2133637395505619028>) 🔼 #founder #gtm
  - [ ] *Show HN* post (`Show HN: Karon – Open-source runtime, SBOM, AI ML-BOM & CVE atlas from K8s to IBM Z`) 📅 2026-12-18 ⏫ #founder #gtm
  - [ ] Reddit `r/devops`, `r/kubernetes`, `r/netsec` live cloud walkthrough post 📅 2026-12-18 🔼 #founder #gtm
  - [x] Republish AI-voiced 1080p YouTube Live Proof Video as Public (<https://youtu.be/ekjd72LrMoQ>) with ElevenLabs founder voiceover, custom thumbnail & synced captions ✅ 2026-12-17 #founder #youtube #gtm
  - [ ] *(Next Cut)* Record updated AI-voiced `v2.0.0` cloud proof video showing Kafka/ES EOL, Ollama/vLLM ML-BOM, `CONFIRMED LOADED` Log4Shell & Top-3 Fixes Impact Simulator 📅 2026-12-18 🔼 #founder #youtube #gtm
- [ ] *(Optional — Talking-Head Intro/Outro)* Test **HeyGen** (using your ElevenLabs voice + 2-minute webcam clip) for a 15-second founder intro/outro on future release videos 🔽 #founder #youtube

### 2. Internal CISO / CIO / CTO Pilot Prep `#pilot` `#founder`

- [ ] **Review Updated `v2.0.0` Executive & Security Pack** before sharing internally:
  - [`docs/EXECUTIVE_BRIEF.md`](./EXECUTIVE_BRIEF.md) (1-page CISO/CTO overview)
  - [`SECURITY.md`](../SECURITY.md) (read-only guarantee, mTLS, RBAC, Cosign supply-chain verification)
  - Live Console <https://demo.karon.sh/> (try **Top-3 Fixes Impact Simulator**, **RBAC Role Preview** dropdown + **Boardroom Brief** PDF/HTML export) ⏫ #founder #pilot
- [ ] **Select 2 Low-Friction Pilot Targets** for a 10-minute read-only proof:
  - 1 non-prod Linux/VMware host (`karon-agent --once --dry-run` — zero writes, zero network egress)
  - 1 staging Kubernetes cluster (`helm install karon oci://ghcr.io/karon-sh/charts/karon`) ⏫ #founder #pilot
- [ ] **Validate Internal 3rd-Party Integration Priorities** with platform/security leads (confirm which of Slack, MS Teams, Jira, PagerDuty, ServiceNow CMDB, GetDX, or Entra ID / Google SSO + SCIM to connect first in pilot) 🔼 #founder #pilot

### 3. Commercial / Karon Cloud & Legal Foundations `#cloud` `#gtm` `#founder`

- [ ] **Decide Commercial Licensing & Entity Structure** once 3–5 external teams express Cloud/Enterprise interest (keep `karon-sh/karon` Apache-2.0 Open Core; keep private `karon-sh/karon-cloud` repo for multi-tenant SaaS control plane, Stripe billing, & managed onboarding; check UK trademark / Ltd registration) 🔽 #founder #cloud

---

## Part 2 — Agent / Engineering Backlog — What's Next (AI Queue) `#agent`

> [!todo] Ready to Hand Off
> Disciplined SemVer queue starting with tomorrow's live cloud field-verification patch (`v2.0.1`), followed by operator UX & air-gapped enterprise capabilities (`v2.1.0`), and scale/SaaS foundations (`v2.2.0`).

### Milestone `v2.0.1` — Live `v2.0.0` Multi-Cloud Proof, Demo Seed Showcase & Field Hardening `#v2-0-1` `#agent`

- [ ] **Execute & Verify Live `v2.0.0` 3-Cloud Run (`karon-cloud-lab`)** — tear up AWS + GCP/GKE + Azure (`36e42d8`), verify every new `v2.0.0` capability against real infrastructure with `KARON_SEED_DEMO=false` (`CONFIRMED LOADED` Log4Shell, Kafka 3.5.1 + Elasticsearch 7.17.10 EOL & hardening, Ollama + vLLM ML-BOM & `unsafe-ml-pickle`, K8s `/version` EOL + `nginx:latest` Policy #8, `make trigger-drift` SBOM Drift Diff, Top-3 Fixes Impact Simulator, 1-Click mTLS Enrollment, `--net-conntrack`), fix any field edge cases discovered, and tear down cleanly to `$0.00/hr` 📅 2026-12-18 ⏫ #agent #v2-0-1 #cloud
- [ ] **Refresh Demo Seed Data (`internal/server/demo.go`) for `v2.0.0` Public Showcase** — enrich `--seed-demo` (`https://demo.karon.sh/`) with realistic Kafka & Elasticsearch brokers, an Ollama/vLLM AI inference app emitting CycloneDX 1.5 ML-BOM components, `karon:loaded_in_memory=true` on Log4Shell, and 2 historical snapshots on `order-fulfilment-api` so public visitors immediately see **CONFIRMED LOADED**, **SBOM Drift Diff**, **AI ML-BOM**, and **Top-3 Fixes Impact Simulator** populated out of the box ⏫ #agent #v2-0-1 #ui
- [ ] **Verify `demo.karon.sh` Live Render Deployment & Clean-Box Guide CI** — confirm Render auto-deployed `v2.0.0` cleanly and extend `scripts/verify-guides.sh` to validate the new `v2.0.0` endpoints (`/api/v1/remediation/impact`, `/api/v1/apps/{id}/sbom-diff`, `?severity=LOADED`) 🔼 #agent #v2-0-1 #qa

### Milestone `v2.1.0` — Air-Gapped Enclaves, Custom Compliance, One-Click PRs & Deep Hardening `#v2-1` `#agent`

- [ ] **Air-Gapped Offline Vulnerability & EOL Bundle Export/Import** — add `karon-server --export-intel-bundle` / `--import-intel-bundle` (signed tar/JSON snapshot containing OSV advisories, CISA KEV, EPSS baselines, and `endoflife.date` lifecycles) for zero-internet defense, banking CDE, and mainframe enclaves ⏫ #agent #v2-1 #security
- [ ] **Custom Regulatory Compliance Frameworks via YAML (`--compliance-file`)** — allow CISOs/auditors to define custom compliance control packs (e.g., **UK FCA / PRA Operational Resilience**, **SOC 2 Type II**, **FedRAMP Moderate**) in YAML alongside built-in EU DORA, PCI-DSS 4.0, ISO 27001, and NIS2 ⏫ #agent #v2-1 #compliance
- [ ] **Optional 1-Click GitHub / GitLab Remediation PR Generator** — allow teams without Mend Renovate to open scoped dependency/Dockerfile upgrade PRs directly from the **Top-3 Fixes Blast-Radius Impact Simulator** or App Detail Fix Kit using least-privilege GitHub App / GitLab tokens 🔼 #agent #v2-1 #integrations
- [ ] **Windows IIS & Linux Service Deep Hardening Checks** — expand passive posture auditing with Windows IIS security checks (`customErrors=Off`, weak TLS 1.0/1.1 Schannel bindings, elevated `w3wp` AppPool identities) and Linux SSH/systemd exposure checks 🔼 #agent #v2-1 #security
- [ ] **Historical Fleet Snapshot Time-Travel & CSV/PDF Executive Diff** — allow security leads to compare org-wide hygiene, KEVs, and EOL counts between two dates (`Last 7d` / `Last 30d` / custom range) inside Scorecards & Boardroom Briefings 🔽 #agent #v2-1 #ui

### Milestone `v2.2.0` — Enterprise Fleet Scale, OTel Correlation & Karon Cloud Launch `#v2-2` `#cloud` `#agent`

- [ ] **10,000-Host Live PostgreSQL 16 Stress & Materialized Rollups** — optimize `GetOverview`, `ListApps`, and `GetServiceTopology` with optional indexed summary views / PgBouncer guidance and verify `< 150 ms` p99 at 10,000 live hosts & 250,000 SBOM components in nightly CI ⏫ #agent #v2-2 #perf
- [ ] **OpenTelemetry Service & Request-Rate Correlation (Optional)** — ingest lightweight OTel service names & RPS/error metrics alongside TCP/conntrack topology so Attack Paths rank internet-exposed high-traffic services ahead of idle endpoints 🔼 #agent #v2-2 #topology
- [ ] **Karon Cloud Private SaaS Control Plane (`karon-sh/karon-cloud`)** — once 3–5 external design partners sign up via Discussions, bootstrap the thin commercial SaaS wrapper importing `github.com/karon-sh/karon/internal/server` with PostgreSQL 16 RLS tenant isolation, org signup, and Stripe metering (zero OSS forks) 🔽 #agent #v2-2 #cloud

---

## Part 3 — Completed (`v1.0.0` – `v2.0.0`) `#done`

- [x] **`v2.0.0` Signed Release, Marketing & 3-Cloud Lab Prep** — Shipped Cosign-signed `v2.0.0` binaries/packages/SBOM, GHCR images, OCI Helm chart, synced `karon-sh/homebrew-tap`, refreshed <https://karon.sh> landing page + 11 engineering how-to guides + Executive Brief, and prepped [`karon-sh/karon-cloud-lab`](https://github.com/karon-sh/karon-cloud-lab) (`36e42d8`) for live `v2.0.0` verification ✅ 2026-12-17
- [x] **SBOM Drift Diff Viewer & "Top-3 Fixes" Blast-Radius Impact Simulator** — `GET /api/v1/apps/{id}/sbom-diff` side-by-side Added/Removed/Upgraded tab + RBAC-scoped `GET /api/v1/remediation/impact` Top-3 Fixes simulator with copyable upgrade commands ✅ 2026-12-17
- [x] **In-Memory Loaded Reachability, AI/LLM ML-BOM & Managed Cloud PaaS** — Passive Linux `/proc/<pid>/maps` & `/proc/<pid>/fd` `CONFIRMED LOADED` verification, AI/LLM Shadow AI discovery (Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM, Qdrant/Milvus/Weaviate/ChromaDB + CycloneDX 1.5 ML-BOM + `shadow-ai-exposed` & `unsafe-ml-pickle`), and agentless AWS/GCP/Azure managed PaaS (`--aws-paas`, `--gcp-paas`, `--azure-paas`) + K8s `/version` EOL ✅ 2026-12-17
- [x] **First-Class Backend Infrastructure, Brokers & 30-Product EOL Radar** — Passive detectors & hardening checks (`kafka-plaintext`, `search-unauthenticated`, `infra-control-exposed`) for Kafka, ZooKeeper, RabbitMQ, ActiveMQ, Redpanda, NATS, Pulsar, Elasticsearch, OpenSearch, ClickHouse, Cassandra, Valkey, Memcached, etcd, Traefik, Kong, Caddy, Varnish, Vault, Consul, Keycloak, Jenkins, Spark/Flink, Prometheus/Grafana/OTel + live `endoflife.date` sync (`--eol-sync-interval`) ✅ 2026-12-17
- [x] **Autonomous Ops, Deep Topology, Connectors & Commercial Open-Core Foundations (`v1.3`–`v2.0`)** — Container image supply-chain checks & Policy #8, real-time drift/expiry alerts (`--alert-cooldown`), HA advisory-locked DX/ServiceNow syncs, bidirectional ServiceNow CMDB + Teams Adaptive Cards + Jira Epics + PagerDuty, K8s `Service`/`Ingress` topology + `--net-conntrack` + interactive graph filters/BFS/SVG/PNG, Postgres 16 RLS, 1-Click Agent mTLS Enrollment & auto-rotation, Multi-Enclave Federation, SCIM 2.0, Playwright demo recorder, and nightly 500-proc overhead (`0.00 MB` heap delta) + 10k-host scale CI ✅ 2026-12-17
- [x] **`v1.2.1` Live Multi-Cloud, Mainframe & Polyglot Verification + Field Hardening** — Built & published [`karon-sh/karon-cloud-lab`](https://github.com/karon-sh/karon-cloud-lab) (15 live hosts across AWS, GCP, Managed GKE, Azure, Windows IIS, RHEL 9 SELinux, IBM Z `s390x` COBOL, IBM z/OS 2.4, and 21 real runtimes — zero demo data), caught & shipped 9 real-world fixes, and published AI-voiced 1080p live proof walkthrough (<https://youtu.be/ekjd72LrMoQ>) ✅ 2026-12-17
- [x] **`v1.2.0` `karon.sh` Launch, Brand Kit & Socials** — Custom apex domain <https://karon.sh>, <https://demo.karon.sh/>, Cosign-signed OCI Helm chart, GitHub org avatar/social preview/Discussions, `hello@karon.sh` + `security@karon.sh` email forwarding, YouTube channel (`@karon-sh`), LinkedIn company page, X (`@get_karon_sh`), and Homebrew tap ✅ 2026-12-16
- [x] **`v1.0.0` – `v1.1.0` Core Platform & 3-Wave Red-Team Hardening** — Cross-platform agent (`linux/{amd64,arm64,s390x,ppc64le}`, `aix/ppc64`, `windows/amd64`, `darwin/arm64`), top 10+ languages + COBOL/IIS/SPA, CycloneDX 1.5 SBOMs, OSV.dev + Grype + KEV + EPSS + OpenVEX, DORA/PCI-DSS/ISO 27001/NIS2 compliance packs, Mend Renovate & read-only MCP Server, OIDC SSO + RBAC, PostgreSQL 16 + SQLite parity, agent LPE elimination, CSRF/SSRF/SIEM hardening ✅ 2026-12-15
