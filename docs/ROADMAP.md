# Karon Product Roadmap & Prioritized Backlog

Karon is developed under the **Apache-2.0** license with a strict commitment to zero-risk read-only discovery, standard CycloneDX 1.5 SBOMs, and air-gapped enterprise deployability.

---

## Shipped (`v0.6.0` / `main`)

- **Instant Global Zero-Day Search (`⌘K` / `Ctrl+K` Command Palette) & Emergency Incident Brief**: Sub-second cross-entity search (`GET /api/v1/search?q=...`) spanning CVEs, SBOM libraries, SPDX licenses, applications, live runtimes, Git repositories, and TLS certificates — plus 1-click ready-to-paste Markdown Blast Radius Incident Briefs for Slack/Teams/Executive escalation.
- **Live Code-to-Prod Provenance ("Which Git Repo Built This Process?")**: Passive, secret-scrubbed extraction of `git_repo`, `git_commit`, and `image_ref` from Go `debug/buildinfo`, JVM JAR `git.properties`/`MANIFEST.MF`, `.git/HEAD`+`.git/config`, `package.json`, `Cargo.toml`, `pyproject.toml`, and OCI/CI container env vars — surfaced directly in App Deep Dive and Backstage YAML.
- **Runtime Policy-as-Code Engine (`karon-policy`)**: Declarative runtime governance (`GET /api/v1/policies/evaluate?fail_on=high`, customizable via `KARON_POLICY_FILE`) shipping with 6 built-in enterprise policies (zero exposed CISA KEV, zero prod EOL runtimes, zero expired/<14d TLS certs, zero high-risk copyleft/source-available licenses, zero shadow processes, verifiable Git provenance) plus copyable CI/CD deployment gates.
- **Open-Source License Risk & Supply-Chain Governance**: Standard CycloneDX 1.5 `licenses[]` capture from Syft, `package-lock.json`, `node_modules/*/package.json`, and `composer.lock`, automatic SPDX risk classification (`high` for `AGPL`/`GPL`/`SSPL`/`BSL`, `medium` for `LGPL`/`MPL`/`EPL`, `low` for `MIT`/`Apache-2.0`/`BSD`), `GET /api/v1/licenses`, and the dedicated **License Risk** console tab.
- **Engineering Team Scorecards, 30-Day Burn-Down Trends & DX (`getdx.com`) / Backstage Export**: Per-team `A`–`F` runtime hygiene grades (`GET /api/v1/scorecards`), automated daily risk burn-down history (`daily_metrics`), 1-click Backstage `catalog-info.yaml` export per application (`GET /api/v1/apps/{id}/backstage`), and an offline DX (`getdx.com`) catalog JSON preview & export ready for future API sync.
- **Cross-Platform Runtime & Served-Folder Discovery (All Top 10+ Languages)**: **Python** (`poetry.lock`/`uv.lock`/`Pipfile.lock`/`requirements.txt`), **JavaScript & TypeScript** (`node`/`bun`/`deno`/`tsx` + Static Frontend SPA/CDN bundles), **Java / Kotlin / Scala** (JVM JAR inspection + `pom.xml`/`gradle.lockfile`), **C# / .NET & Windows Server IIS** (`w3wp.exe` + `applicationHost.config` + `web.config` + NuGet `.deps.json`/`packages.config`), **C / C++** (ELF/Mach-O `libstdc++`/GCC/Clang + `conan.lock`/`vcpkg.json`), **Go** (`debug/buildinfo` + `go.mod`), **Rust** (`rustc` + `cargo-auditable` `.dep-v0` + `Cargo.lock`), **PHP** (Laravel/Symfony/WordPress + `composer.lock`), **Ruby** (Rails/Sidekiq/Puma + `Gemfile.lock`), **Swift** (`Package.resolved`), **Elixir / BEAM** (`mix.lock`), **Nginx / Apache / Envoy**, **Expanded DB & Middleware** (`PostgreSQL`, `Oracle`, `MSSQL`, `Redis`, `RabbitMQ`, `Kafka`, `ActiveMQ`), **COBOL** (`debug/elf` & `/proc/<pid>/maps`), and agentless **IBM z/OS** (z/OSMF/Zowe), **VMware vCenter/ESXi**, **AWS Lambda**, **GCP Cloud Functions/Cloud Run**, and **Azure Functions**.
- **Enterprise Persistence (SQLite + PostgreSQL)**: Zero-config embedded SQLite for single-node/demo deployments AND pure-Go **PostgreSQL (`pgx/v5`)** for HA / multi-replica enterprise fleets (`KARON_DB=postgres://...`), SHA-256 SBOM deduplication, O(1) batched queries, and automatic pod/host TTL pruning.
- **Google Workspace SSO (OIDC) + Demo Mode Preservation**: Zero-dependency Google OAuth2/OIDC sign-in (`KARON_GOOGLE_CLIENT_ID`, `KARON_GOOGLE_CLIENT_SECRET`, `KARON_GOOGLE_ALLOWED_DOMAINS`) with HMAC-SHA256 HttpOnly session cookies — while keeping anonymous zero-login **Demo Mode** completely intact when SSO is unconfigured.
- **"What Changed?" Drift & Change Timeline**: Automatic snapshot-to-snapshot host diffing capturing runtime version drift, newly spawned shadow processes, stopped workloads, SBOM dependency changes, and expiring TLS certificates (`/api/v1/changes` + **Change Timeline** console tab).
- **EPSS + Reachability Triage (Noise Reduction)**: Combines **CISA KEV** + **FIRST.org EPSS** exploit probability + live TCP bind exposure (`0.0.0.0` / `::` internet-exposed vs. private LAN vs. `127.0.0.1` loopback) with one-click **`Exploitable`** filtering.
- **Passive TLS Certificate Expiry Monitoring**: Zero-impact `crypto/x509` inspection of Nginx/Apache TLS certificates and PEM files (plus fast optional loopback TLS peek) flagging expired, expiring-soon, self-signed, and weak-signature (`SHA1`/`MD5`) certificates across `/api/v1/certificates`, App Deep Dive, and Prometheus `/metrics`.
- **Regulatory Compliance & Audit Packs (`DORA`, `PCI-DSS 4.0`, `ISO 27001:2022`, `NIS2`)**: Live SQL technical control evaluations with exact failing applications/certificates, tamper-evident SHA-256 digests, and downloadable Markdown & JSON audit bundles (`/api/v1/compliance` + **Compliance & Audit** console tab).
- **Self-Service Onboarding Wizard, Official Helm Chart, Clean-Box Guide Verification & Cosign Signing**: In-app **"Connect Host"** command generator, production Helm chart (`deploy/helm/karon/`), automated clean-box guide verification (`make test-guides`), instant GitHub Pages Engineering Docs Hub, and keyless Sigstore **Cosign** signing on Releases & GHCR images.
- **AI Modernization & Remediation Assistant**: Grounded P0/P1/P2 remediation & upgrade playbooks per application (`GET /api/v1/apps/{id}/remediation`) with exact ecosystem upgrade commands and optional Gemini / OpenAI / air-gapped Ollama LLM migration narratives.

---

## Prioritized Backlog (Future / Enterprise Deployment-Dependent)

1. **Live DX (`getdx.com`) Scheduled API Push Connector**
   - Build an optional background push worker using `KARON_DX_API_TOKEN` that streams Karon's already-modeled `dx_catalog_preview` service catalog and team scorecards directly into DX on a schedule once organizational API credentials are provisioned.
2. **CMDB & Ticketing Integrations (ServiceNow / Jira)**
   - Bidirectional ownership & CMDB synchronization (pulling authoritative team/owner/tier metadata into Karon and pushing verified runtime/OS records back).
   - Automated remediation ticket creation in Jira / ServiceNow with live auto-verification and closure once `karon-agent` confirms the patched library or upgraded runtime is running in production.
3. **RBAC & Team-Scoped Dashboards**
   - Map Google Workspace groups / OIDC claims to team-scoped views, policy override permissions, and audit-pack export scopes for large multi-division organizations.
4. **Live Container Image Digest & SLSA Attestation Verification**
   - Optionally verify Sigstore Cosign / SLSA provenance attestations on running OCI container digests discovered by Kubernetes DaemonSet agents.
