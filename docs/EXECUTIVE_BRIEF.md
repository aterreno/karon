# Karon — Executive Brief (CISO · CIO · CTO)

## The Problem
Most enterprises know what is in Git, and have partial visibility into cloud VMs — yet when a zero-day like **Log4Shell**, **Spring4Shell**, or an **End-of-Life runtime audit** hits, answering three basic questions takes days of spreadsheets and war rooms:

1. **What is *actually running* in production right now** (including legacy apps deployed years ago across Kubernetes, VMware, bare metal, Windows IIS, IBM AIX, and IBM Z mainframes)?
2. **Which exact libraries, runtimes, OS packages, and TLS certificates** are live on each host — and which ones are **actually reachable and actively exploited (CISA KEV / EPSS)**?
3. **Who owns it, what downstream database can an attacker reach, and what is the fastest verified fix?**

---

## What Karon Delivers (Open-Source · Apache-2.0 · Zero Vendor Lock-In)
Karon is a single, self-hosted **zero-CGO Go platform** (`karon-agent` + `karon-server` + React console) that provides continuous **ground-truth runtime, SBOM, EOL, and vulnerability intelligence** across your entire estate:

- **Full-Estate Coverage in One Atlas**: Kubernetes (zero-config DaemonSet pod attribution + `/version` control-plane EOL), Docker, Linux VMs/bare metal, backend brokers & datastores (**Kafka, RabbitMQ, Elasticsearch/OpenSearch, Valkey, NATS, ClickHouse, Cassandra, etcd, Vault, Consul, Traefik, Kong, Keycloak, Jenkins, Spark/Flink, Prometheus/Grafana** with 30 backend EOL lifecycles), **AI/LLM & Shadow AI** (**Ollama, vLLM, Triton, TGI, llama.cpp, Qdrant/Milvus/Weaviate** + CycloneDX 1.5 ML-BOM), **Managed Cloud Serverless & PaaS** (AWS Lambda/RDS/MSK/ElastiCache/EKS, GCP Cloud Run/SQL/Memorystore/GKE, Azure Functions/Postgres/Redis/AKS), Windows Server (IIS/.NET Service), VMware vCenter/ESXi (agentless), IBM AIX (`ppc64`), IBM Z Linux (`s390x` compiled COBOL), IBM z/OS (agentless z/OSMF/Zowe), and ultra-legacy POSIX hosts (Kernel 2.6 / AIX 7.1).
- **Signal Over Noise (Top 1% Exploitable Risk & Top-3 Fixes)**: Joins live CycloneDX 1.5 SBOMs & ML-BOMs with **OSV.dev**, **Anchore Grype**, **CISA KEV**, **FIRST.org EPSS**, passive **in-memory loaded reachability** (`/proc/<pid>/maps` + `/proc/<pid>/fd` → `CONFIRMED LOADED`), **live TCP/conntrack Attack-Path graphs**, **SBOM Drift Diff**, and the **"Top-3 Fixes" Blast-Radius Impact Simulator** so security and engineering eliminate actively exploited paths first.
- **Compliance & Governance Built In**: Continuous technical control packs with tamper-evident SHA-256 digests for **EU DORA**, **PCI-DSS 4.0**, **ISO 27001:2022**, and **EU NIS2**; 14 passive hardening checks (including mutable `:latest` tags, Kafka plaintext, Shadow AI, unsafe `.pkl` weights); OpenVEX v0.2.0 time-boxed waivers; SPDX copyleft (`AGPL`/`BSL`) license governance; and SHA-256 hash-chained SIEM audit logs.
- **Fits Your Existing Stack**: Native integrations for **Slack**, **Microsoft Teams Adaptive Cards**, **Jira Remediation Epics**, **PagerDuty KEV Escalation**, **Bidirectional ServiceNow CMDB & Auto-Closing Incidents**, **DX (`getdx.com`)**, **Backstage**, **Mend Renovate** (org-wide live preset), **Claude Code & GitHub Copilot** (built-in read-only MCP server), **Prometheus / Grafana**, **OpenTelemetry (OTLP)**, **OIDC SSO + SCIM 2.0**, **1-Click Agent mTLS Enrollment**, **Multi-Enclave Hub-and-Spoke Federation**, and **PostgreSQL 16 Row-Level Security (RLS)**.

---

## How Karon Complements Existing Tools

| Capability | Static Git Scanners (Snyk / Dependabot) | Cloud-Only CNAPP (Wiz / Prisma) | CMDB (ServiceNow) | **Karon** |
|---|---|---|---|---|
| Sees legacy VMs, bare metal, AIX, IBM Z, z/OS | No | Partial / Cloud-first | Manual / Stale | **Yes — continuous ground truth** |
| Sees *running* runtime versions, served folders & Shadow IT | No | Partial | No | **Yes — live `/proc` + artifacts** |
| Self-hosted, air-gap capable, zero telemetry leaves your network | SaaS | SaaS | SaaS | **100% self-hosted (Apache-2.0)** |
| Feeds live ground truth *into* ServiceNow, DX, Renovate & AI agents | No | Partial | Target | **Yes — native idempotent sync & MCP** |

---

## Measured Scale & Operational Safety

Benchmarked on `v2.0.0` (`make bench-budget`, `internal/server/scale_bench_test.go`):
- **2,500 hosts / 25,000 live SBOM components**:
  - `ListApps`: **37 ms** · `GlobalSearch ("log4j")`: **44 ms** · `Overview`: **70 ms**
  - Snapshot Ingestion: **1.14 ms/op** (~875 snapshots/sec) · Org Renovate Preset: **0.67 ms/op**
- **Agent Footprint**: Single-core capped (`GOMAXPROCS=1`), strictly read-only, on-host secret redaction before JSON leaves the host, **`0.00 MB` retained heap delta / `21 ms`** across a 500-process sweep (CI-gated), bounded disk spool resilience during server restarts.
- **Enterprise Security**: Non-root server container (`UID 10001`), strict X.509 mTLS agent auth with automated cert-expiry radar, PostgreSQL multi-replica HA advisory locks, CSRF + rate limiting, Cosign-signed releases & CycloneDX SBOM, `0` npm vulnerabilities & continuous `govulncheck`.

---

## Zero-Risk 1-Day Pilot Rollout

1. **Hour 1 — Zero-Network Dry-Run (Security Sign-Off)**: Run `karon-agent --once --dry-run` on one staging VM and one K8s node; inspect the redacted JSON output locally (sends zero bytes).
2. **Hour 2 — Stand Up Central Server**: Deploy `karon-server` via the official Helm chart against PostgreSQL with mTLS + Entra ID / Okta / Google OIDC SSO.
3. **Day 1 — Read-Only Pilot Scope**: Roll out to 1 Kubernetes cluster (`helm install`), 1 VMware vCenter (agentless read-only user), and 1 legacy RHEL/Windows app via `.rpm`/`.deb` or Windows Service.
4. **Day 2 — Executive Value**: Export the **Boardroom Briefing (PDF/HTML)**, **EU DORA / PCI-DSS 4.0** pack, live **Attack Paths**, and push live ground truth into **ServiceNow CMDB**, **DX**, and **Slack**.
