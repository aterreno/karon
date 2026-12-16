# Contributing to Karon (`karon.sh`)

Thank you for helping make **Karon** the most trusted, zero-risk open-source runtime & CVE landscape platform!

## Project Structure & Open-Core Model

- **Open Source Core (`github.com/karon-sh/karon`)**: Licensed under **Apache-2.0**. Everything required to discover runtimes, served folders, CycloneDX 1.5 SBOMs, CVEs/KEV/EPSS, EOL cycles, attack paths, compliance packs, Mend Renovate presets, and MCP tooling is open source.
- **Commercial / Cloud Offerings (`Karon Cloud` & `Karon Enterprise`)**: Hosted multi-tenant SaaS, multi-enclave federation, SCIM group sync, and SLA-backed enterprise support are developed separately without removing features from the Apache-2.0 core.

## Local Development Workflow

```bash
git clone https://github.com/karon-sh/karon.git
cd karon

# Run Go tests with race detector + frontend tests + build
make test && make build

# Run local multi-runtime E2E (Node.js, Python 3, Go)
make test-e2e

# Boot the full 18-container fake enterprise estate (Postgres 16 + strict mTLS + Grype)
make mock-prod && make mock-prod-verify
```

## Architectural Invariants (Required for All PRs)

1. **Cross-platform agent**: `karon-agent` must compile cleanly with `CGO_ENABLED=0` for Linux (`amd64`, `arm64`, `s390x`, `ppc64le`), IBM AIX (`aix/ppc64`), Windows (`windows/amd64`), and macOS (`darwin/arm64`).
2. **Strictly read-only inspection**: Never mutate target workload files, attach `ptrace`, execute untrusted binaries, or send signals to observed processes.
3. **On-host secret redaction**: Every CLI flag, URL credential, or token pattern must be redacted on-host before JSON serialization.
4. **Standard CycloneDX 1.5 PURLs**: All native SBOM extractors must emit valid PURLs so OSV.dev and Anchore Grype matching stay accurate.
5. **Graceful offline operation**: Syft, Grype, OSV.dev, and external LLMs must always remain optional.

## Developer Certificate of Origin (DCO)

By submitting a pull request to `karon-sh/karon`, you certify that you wrote or have the legal right to submit the contribution under the **Apache-2.0** license (`git commit -s` recommended):

```text
Signed-off-by: Your Name <you@example.com>
```

## Security Disclosures

Please do **not** open public GitHub Issues for security vulnerabilities. Follow [SECURITY.md](./SECURITY.md) to report privately via GitHub Security Advisories.
