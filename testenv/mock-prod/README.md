# Karon Local Fake Enterprise Production Estate (`$0` / Zero Cloud Spend)

Spin up a **complete, 11-app multi-platform enterprise production estate** right on your laptop with **ZERO `--seed-demo` synthetic data** — every host, OS (`Alpine apk`, `Rocky Linux 8 rpm`, `Debian dpkg`, `IBM Z s390x` compiled GnuCOBOL, `IBM z/OS 2.4`, `VMware vCenter 7.0.3` + `ESXi 6.5/7.0/8.0`, `AWS Lambda`, `GCP Cloud Functions/Run`, `Azure Functions`, and the `Kernel 2.6 / AIX 7.1` POSIX probe), CVE, CISA KEV, AGPL license, expired/expiring TLS cert, Shadow IT process, hardening finding, live TCP attack path, mTLS client cert, MCP tool call, and 3rd-party webhook delivery is 100% live.

## Architecture

| Service / Host | Platform / OS | What It Exercises Live |
|---|---|---|
| **Karon Console** (`http://localhost:8080/app`) | PostgreSQL 16 + HTTPS/mTLS (`:8443`) | Strict agent X.509 mTLS (`401` without client cert), Anchore Grype + OSV.dev + CISA KEV + EPSS, MCP Server, Org Renovate Preset, SHA-256 SIEM `audit.jsonl` |
| **Mock 3rd-Party Receiver & Emulators** (`http://localhost:9099`) | Live Web UI + REST | Inbound **Slack**, **ServiceNow (`cmdb_ci_appl` + `incident`)**, **DX (`getdx.com`)** + Outbound **vCenter/ESXi**, **AWS Lambda**, **GCP**, **Azure** API emulators |
| **Prometheus** (`http://localhost:9090`) | Live Metrics Scrape | Scrapes `https://karon-server:8443/metrics` |
| **`dc1-k8s-checkout01`** (`checkout-api`) | Alpine Linux (`apk`) | EOL Node 18, vulnerable `lodash`/`axios`, **AGPL-3.0-only** license, Git provenance, live TCP sockets to Postgres/Redis/ERP (mTLS `CN=agent-checkout-prod`) |
| **`dc2-vmw-erp01`** (`warehouse-erp-legacy`) | Alpine Linux (`apk`) | EOL Python 3.9, **CISA KEV** Log4j & Spring `pom.xml`, backdated 2021 age, `root`, JDWP `:5005`, redacted CLI secret, live Postgres/Redis Attack Paths, **Shadow IT** `/var/www/promo-2020` (mTLS `CN=agent-erp-legacy`) |
| **`dc1-edge-portal01`** (`partner-portal-spa`) | Alpine Linux (`apk`) | EOL Nginx 1.24, static SPA (`jQuery 3.4.1`, `Handlebars 4.5.3`, CDN `Lodash`), plain HTTP `:80`, **real EXPIRED TLS cert** (`:8443`), **7-day EXPIRING PEM** (mTLS `CN=agent-portal-edge`) |
| **`dc1-rhel-billing01`** (`billing-rpm-service`) | **Rocky Linux 8 (`rpm`)** | RHEL-family RPM OS package inventory + polyglot **Rust (`Cargo.lock`), PHP (`composer.lock`), Ruby (`Gemfile.lock`)** (mTLS `CN=agent-rocky-rpm`) |
| **`dc2-legacy-posix01`** (`legacy-posix-payroll`) | **Debian 11 (`dpkg`) + POSIX Probe** | Runs zero-dependency `scripts/karon-legacy-probe.sh` (Kernel 2.6 / AIX 7.1 probe) submitting over mTLS (`CN=agent-legacy-probe`) |
| **`ibmz-lpar-cobol01`** (`zlinux-ledger-cobol`) | **Real IBM Z (`linux/s390x` QEMU)** | Compiles & runs a genuine native `s390x` **GnuCOBOL ELF daemon** (`libcob.so.4`, backdated 2021) crawled by real `karon-agent-linux-s390x` over mTLS (`CN=agent-ibmz-s390x`) |
| **`LPAR-EMU-Z15`** (`core-ledger-cics`) | **IBM z/OS 2.4 (`ibm-zos`)** | Agentless z/OSMF poll (`zosmf-sim.py`): **CICS 5.5 [EOL]**, **Enterprise COBOL 6.2 [EOL]**, **Db2 12.1 [EOL]**, **IBM MQ 9.3**, USS Liberty |
| **vCenter + 3 ESXi Hosts** (`vmware-dc1-virtualization`) | **vCenter 7.0.3 + ESXi 6.5 / 7.0 / 8.0** | Agentless vSphere REST poll: flags **ESXi 6.5 & 7.0.3 [EOL]** alongside **ESXi 8.0.3** |
| **Multi-Cloud Serverless** | **AWS Lambda · GCP · Azure Functions** | Agentless cloud API polls: `aws-commerce-lambdas` (EOL Node 18 / Python 3.8), `gcp-loyalty-serverless` (EOL Python 3.9 + Cloud Run), `azure-billing-functions` (EOL .NET 6 / Node 18) |

> **Windows Server & IIS** is verified natively on every push via the free `windows-latest` job in `.github/workflows/ci.yml` (compiling and running real `karon-agent.exe --once --dry-run` on Windows Server).

## Quick Commands

```bash
make mock-prod          # Start the entire 11-app multi-platform $0 fake prod estate
make mock-prod-verify   # Assert all 11 apps, IBM Z s390x COBOL, z/OS, VMware, AWS/GCP/Azure, mTLS, CVEs, TLS, Posture, Attack Paths, Slack/Snow/DX, MCP & SIEM
make mock-prod-drift    # Inject live Shadow IT + dependency upgrade & verify Change Timeline
make mock-prod-down     # Tear down all containers & volumes cleanly
```
