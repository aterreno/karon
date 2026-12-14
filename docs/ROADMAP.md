# Karon Product Roadmap & Prioritized Backlog

Karon is developed under the **Apache-2.0** license with a strict commitment to zero-risk read-only discovery, standard CycloneDX 1.5 SBOMs, and air-gapped enterprise deployability.

---

## Shipped (`v0.4.x` / `main`)

- **Cross-Platform Runtime & Served-Folder Discovery**: Java/Kotlin (JVM + JAR/Spring Boot/Tomcat), Node.js/Bun/Deno, Python, Go (`debug/buildinfo`), .NET Core & .NET Framework, **Windows Server & IIS (`w3wp.exe` + `applicationHost.config` + `web.config` + NuGet `.deps.json`/`packages.config`)**, Static Frontend SPA & CDN bundles (`jQuery`, `React`, `AngularJS`, `Vue`, `Bootstrap`, `Lodash`), Ruby, PHP, Nginx, Apache, COBOL (`debug/elf` & `/proc/<pid>/maps`), and agentless IBM z/OS (z/OSMF/Zowe), VMware vCenter/ESXi, AWS Lambda, GCP Cloud Functions/Cloud Run, and Azure Functions.
- **Enterprise Persistence (SQLite + PostgreSQL)**: Zero-config embedded SQLite for single-node/demo deployments AND pure-Go **PostgreSQL (`pgx/v5`)** for HA / multi-replica enterprise fleets (`KARON_DB=postgres://...`), SHA-256 SBOM deduplication, O(1) batched queries, and automatic pod/host TTL pruning.
- **Security & Observability**: On-host cmdline secret redaction, mTLS corporate PKI + retry backoff, constant-time ingest & read Bearer auth, gzip-bomb caps, **CISA KEV** active-exploitation prioritization, deduplicated Slack/Teams webhook alerting, executive CSV exports, and native Prometheus `/metrics`.
- **AI Modernization & Remediation Assistant**: Grounded P0/P1/P2 remediation & upgrade playbooks per application (`GET /api/v1/apps/{id}/remediation`) with exact ecosystem upgrade commands and optional Gemini / OpenAI / air-gapped Ollama LLM migration narratives.

---

## Prioritized Backlog

### Next Up (Near-Term)
1. **Google SSO (OIDC) Authentication + Demo Mode Preservation**
   - Native Google OAuth2 / OIDC login for `karon-server` with optional domain allow-list (`KARON_GOOGLE_ALLOWED_DOMAINS`) and team-scoped dashboards.
   - Keep zero-login **Demo Mode** (`KARON_SEED_DEMO=true` / anonymous read when OIDC is unset) fully intact for public demos and local labs.
2. **"What Changed?" Drift & Change Timeline**
   - Diff consecutive SHA-256 snapshots per app/host to surface newly spawned shadow processes, newly introduced CVEs/KEVs, unexpected runtime version drift, and dormant servers waking up.
3. **Self-Service In-App Onboarding Wizard + Official Helm Chart + Signed Releases**
   - Interactive **"Connect a Host / Cloud"** modal inside `/app` generating ready-to-paste `--dry-run` and production rollout commands.
   - Versioned OCI Helm Chart for Kubernetes (`karon-server` + PostgreSQL + `karon-agent` DaemonSet) and Cosign/SLSA provenance attestations on releases & GHCR images.

### Mid-Term Security & Visibility
4. **EPSS + Reachability Triage (Noise Reduction)**
   - Combine **CISA KEV** + **FIRST.org EPSS** exploit probability + listening TCP ports / internet-facing tags to prioritize the top 1% actually exploitable vulnerabilities.
5. **TLS Certificate Expiry & Live Database/Middleware Discovery**
   - Passive TLS handshake inspection on local listening ports (`443`, `8443`) to flag expiring internal certificates before outages occur, plus deeper version/schema metadata for PostgreSQL, Oracle, MSSQL, Db2, and IBM MQ.
6. **Regulatory Compliance & Audit Packs (DORA / PCI-DSS 4.0 / NIS2 / ISO 27001)**
   - Timestamped audit evidence bundles proving continuous production asset inventory, CycloneDX SBOM coverage, EOL governance, and KEV remediation SLAs.

### Future / Enterprise Deployment-Dependent
7. **CMDB & Ticketing Integrations (ServiceNow / Backstage / Jira)**
   - Deferred until active enterprise rollout; bidirectional ownership sync and auto-closing remediation tickets verified by live agent sweeps.
