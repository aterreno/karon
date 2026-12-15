# Security Policy & Threat Model — Karon

Karon is built to be deployed safely across regulated enterprise production estates (retail, financial services, healthcare, public sector) without introducing operational or confidentiality risk.

---

## 1. Core Security Guarantees

1. **Strictly Read-Only Host Inspection**:
   - `karon-agent` never modifies application files, never attaches debuggers (`PTRACE_ATTACH`), never injects agents into JVMs/runtimes, and never sends signals to target workloads.
   - Resource guardrails are compiled into the binary: `GOMAXPROCS=1` (single-core cap), `nice -n 19` for optional Syft invocations, per-probe `context.WithTimeout` deadlines, bounded in-memory caches, and `debug.FreeOSMemory()` after every sweep.
2. **Zero-Secret On-Host Redaction**:
   - Command-line flags (`--password`, `--token`, `--secret`, `-Ddb.password=...`, `AWS_SECRET_ACCESS_KEY=...`, `Authorization: Bearer ...`, `postgres://user:pass@host`) are scrubbed to `[REDACTED]` **on the host before JSON serialization**.
   - Git provenance URLs strip embedded credentials (`https://token@github.com/...` → `https://github.com/...`).
   - AI fix prompts and MCP tool responses exclude private IPs, hostnames, and credentials.
3. **Zero-PII Architecture**:
   - Karon collects only infrastructure metadata (OS, kernel, runtime version, served path, CycloneDX 1.5 dependency PURLs, TLS certificate metadata, listening/outbound TCP ports). It never reads application databases, HTTP request payloads, or customer data.
4. **Hardened Server Surface**:
   - **Non-root container**: `ghcr.io/aterreno/karon-server` runs as `UID 10001` (`karon`) on `alpine:3.22` with pinned Anchore Grype (`v0.122.1`) and Syft (`v1.18.1`).
   - **Transport & Agent Auth**: Native TLS 1.2+/1.3 with strict X.509 **mutual TLS (`--mtls-require-agent`)** plus constant-time Bearer token verification (`crypto/subtle.ConstantTimeCompare`).
   - **Human SSO & RBAC**: Provider-agnostic OIDC Discovery (`Google Workspace`, `Microsoft Entra ID`, `Okta`, `Keycloak`, `Auth0`) with HMAC-SHA256 `HttpOnly` `SameSite=Lax` cookies, defense-in-depth `Origin`/`Sec-Fetch-Site` CSRF verification on mutations, and YAML per-team RBAC (`admin`, `security_auditor`, `team_member`).
   - **Anti-DoS Controls**: Bounded compressed (32 MB) / decompressed (64 MB) snapshot limits, bounded concurrent ingest semaphore (HTTP `429`), per-IP token-bucket rate limiting on search/MCP/auth endpoints, and strict HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`).
   - **Tamper-Evident Audit Trail**: Append-only SHA-256 hash-chained JSONL SIEM audit log (`--audit-log`) verified via `GET /api/v1/audit`.

---

## 2. Least-Privilege Permissions Matrix

| Target Platform | Access Required | Why |
|---|---|---|
| **Kubernetes DaemonSet** | `hostPID: true`, `readOnlyRootFilesystem: true`, drop `ALL` + add `SYS_PTRACE`, `DAC_READ_SEARCH`; Read-only `ClusterRole` (`pods: [get, list]`) | Read `/proc/<pid>` across containers & resolve container IDs to Pod labels/digests |
| **Linux VM / Bare Metal** | Hardened `systemd` unit (`ProtectSystem=strict`, `NoNewPrivileges=true`) or cron | Read `/proc`, served lockfiles, and OS package DB (`rpm`/`dpkg`/`apk`) |
| **Windows Server (IIS/.NET)** | Read-only service account (`KaronAgent` Windows Service) | Read `applicationHost.config`, `web.config`, and `*.deps.json` |
| **VMware vCenter / ESXi** | Read-only vSphere API user (zero agent installed on ESXi) | Query `/api/appliance/system/version` and `/api/vcenter/host` |
| **IBM z/OS (Mainframe)** | Read-only z/OSMF / Zowe REST user (zero agent installed on LPAR) | Query `/zosmf/info`, `/zosmf/restjobs/jobs`, `/zosmf/swmgmt/swi` |
| **AWS / GCP / Azure Serverless** | Read-only IAM (`lambda:ListFunctions`, `cloudfunctions.functions.list`, `Microsoft.Web/sites/read`) | Agentless function runtime & EOL inventory |

---

## 3. Supply-Chain Verification (Cosign & SBOM)

Every GitHub Release and GHCR container image is cryptographically signed using keyless **Sigstore Cosign** and accompanied by a full **CycloneDX 1.5 SBOM** of Karon itself:

```bash
# Verify container image signature
cosign verify \
  --certificate-identity-regexp="https://github.com/aterreno/karon/" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  ghcr.io/aterreno/karon-server:1.1.0

# Verify release binary checksums & release SBOM
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp="https://github.com/aterreno/karon/" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  checksums.txt
sha256sum -c checksums.txt --ignore-missing
```

Continuous self-scanning runs on every commit in GitHub Actions CI: `govulncheck ./...`, `npm audit --audit-level=high`, `go vet ./...`, Go race detector (`go test -race ./...`), Playwright browser E2E, and live Docker Compose mTLS smoke tests.

---

## 4. Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

1. Use GitHub **Private Vulnerability Reporting** under the repository's **Security → Advisories → Report a vulnerability** tab: https://github.com/aterreno/karon/security/advisories/new
2. Include reproduction steps, affected component (`karon-agent`, `karon-server`, `web/`, or Helm chart), and impact assessment.
3. We aim to acknowledge reports within **48 hours** and issue patched releases with updated Cosign signatures and SBOMs as rapidly as possible.
