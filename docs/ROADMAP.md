# Karon Product Roadmap & Prioritized Backlog

Karon is developed under the **Apache-2.0** license with a strict commitment to zero-risk read-only discovery, standard CycloneDX 1.5 SBOMs, and air-gapped enterprise deployability.

---

## Shipped (`v0.5.0` / `main`)

- **Cross-Platform Runtime & Served-Folder Discovery (All Top 10+ Languages)**: **Python** (`poetry.lock`/`uv.lock`/`Pipfile.lock`/`requirements.txt`), **JavaScript & TypeScript** (`node`/`bun`/`deno`/`tsx` + Static Frontend SPA/CDN bundles), **Java / Kotlin / Scala** (JVM JAR inspection + `pom.xml`/`gradle.lockfile`), **C# / .NET & Windows Server IIS** (`w3wp.exe` + `applicationHost.config` + `web.config` + NuGet `.deps.json`/`packages.config`), **C / C++** (ELF/Mach-O `libstdc++`/GCC/Clang + `conan.lock`/`vcpkg.json`), **Go** (`debug/buildinfo` + `go.mod`), **Rust** (`rustc` + `cargo-auditable` `.dep-v0` + `Cargo.lock`), **PHP** (Laravel/Symfony/WordPress + `composer.lock`), **Ruby** (Rails/Sidekiq/Puma + `Gemfile.lock`), **Swift** (`Package.resolved`), **Elixir / BEAM** (`mix.lock`), **Nginx / Apache / Envoy**, **Expanded DB & Middleware** (`PostgreSQL`, `Oracle`, `MSSQL`, `Redis`, `RabbitMQ`, `Kafka`, `ActiveMQ`), **COBOL** (`debug/elf` & `/proc/<pid>/maps`), and agentless **IBM z/OS** (z/OSMF/Zowe), **VMware vCenter/ESXi**, **AWS Lambda**, **GCP Cloud Functions/Cloud Run**, and **Azure Functions**.
- **Enterprise Persistence (SQLite + PostgreSQL)**: Zero-config embedded SQLite for single-node/demo deployments AND pure-Go **PostgreSQL (`pgx/v5`)** for HA / multi-replica enterprise fleets (`KARON_DB=postgres://...`), SHA-256 SBOM deduplication, O(1) batched queries, and automatic pod/host TTL pruning.
- **Google Workspace SSO (OIDC) + Demo Mode Preservation**: Zero-dependency Google OAuth2/OIDC sign-in (`KARON_GOOGLE_CLIENT_ID`, `KARON_GOOGLE_CLIENT_SECRET`, `KARON_GOOGLE_ALLOWED_DOMAINS`) with HMAC-SHA256 HttpOnly session cookies — while keeping anonymous zero-login **Demo Mode** completely intact when SSO is unconfigured.
- **"What Changed?" Drift & Change Timeline**: Automatic snapshot-to-snapshot host diffing capturing runtime version drift, newly spawned shadow processes, stopped workloads, SBOM dependency changes, and expiring TLS certificates (`/api/v1/changes` + **Change Timeline** console tab).
- **EPSS + Reachability Triage (Noise Reduction)**: Combines **CISA KEV** + **FIRST.org EPSS** exploit probability + live TCP bind exposure (`0.0.0.0` / `::` internet-exposed vs. private LAN vs. `127.0.0.1` loopback) with one-click **`Exploitable`** filtering.
- **Passive TLS Certificate Expiry Monitoring**: Zero-impact `crypto/x509` inspection of Nginx/Apache TLS certificates and PEM files (plus fast optional loopback TLS peek) flagging expired, expiring-soon, self-signed, and weak-signature (`SHA1`/`MD5`) certificates across `/api/v1/certificates`, App Deep Dive, and Prometheus `/metrics`.
- **Regulatory Compliance & Audit Packs (`DORA`, `PCI-DSS 4.0`, `ISO 27001:2022`, `NIS2`)**: Live SQL technical control evaluations with exact failing applications/certificates, tamper-evident SHA-256 digests, and downloadable Markdown & JSON audit bundles (`/api/v1/compliance` + **Compliance & Audit** console tab).
- **Self-Service Onboarding Wizard, Official Helm Chart & Cosign Signing**: In-app **"Connect Host"** command generator (Linux, Windows/IIS, Helm/K8s, Docker, AWS/GCP/Azure, vCenter, AIX, IBM Z/z/OS), production Helm chart (`deploy/helm/karon/`), and keyless Sigstore **Cosign** signing on GitHub Releases & multi-arch GHCR container images.
- **AI Modernization & Remediation Assistant**: Grounded P0/P1/P2 remediation & upgrade playbooks per application (`GET /api/v1/apps/{id}/remediation`) with exact ecosystem upgrade commands and optional Gemini / OpenAI / air-gapped Ollama LLM migration narratives.
- **Security & Observability**: On-host cmdline secret redaction, mTLS corporate PKI + retry backoff, constant-time ingest & read Bearer auth, gzip-bomb caps, deduplicated Slack/Teams webhook alerting, executive CSV exports, and native Prometheus `/metrics`.

---

## Prioritized Backlog (Future / Enterprise Deployment-Dependent)

1. **DX (`getdx.com`) Engineering Catalog & Scorecards Connector**
   - Sync Karon's live runtime truth, End-of-Life posture, CycloneDX SBOM coverage, and CISA KEV / EPSS vulnerability scores directly into **DX** service catalogs and engineering scorecards via the DX API.
   - Surface per-team runtime hygiene, modernization velocity, and legacy burn-down metrics alongside developer productivity signals.
2. **CMDB & Ticketing Integrations (ServiceNow / Backstage / Jira)**
   - Bidirectional ownership & CMDB synchronization (pulling authoritative team/owner/tier metadata into Karon and pushing verified runtime/OS records back).
   - Automated remediation ticket creation in Jira / ServiceNow with live auto-verification and closure once `karon-agent` confirms the patched library or upgraded runtime is running in production.
3. **RBAC & Team-Scoped Dashboards**
   - Map Google Workspace groups / OIDC claims to team-scoped views and audit-pack export permissions for large multi-division organizations.
4. **External Artifact & Registry SBOM Correlation**
   - Correlate running container digests and served folders back to CI build provenance (SLSA / Git commit SHA) to pinpoint the exact source repository responsible for an unpatched production process.
