# Multi-Cloud, Serverless & Hybrid Deployment Guide

Karon is designed to map **your entire estate into a single inventory** — whether a workload runs in AWS, GCP, Azure, Kubernetes, VMware, bare metal, IBM AIX, or IBM Z mainframes.

All collectors (host daemons, Kubernetes DaemonSets, sidecars, agentless cloud/hypervisor/mainframe pollers, and ultra-legacy SSH probes) emit the **exact same gzipped `Snapshot` + CycloneDX 1.5 SBOM JSON** to `POST /api/v1/snapshots`.

---

## Public Container Images (GHCR)

Multi-arch (`linux/amd64` + `linux/arm64`) images are published automatically on every release and `main` build:

```bash
docker pull ghcr.io/karon-sh/karon-server:latest
docker pull ghcr.io/karon-sh/karon-agent:latest
```

---

## 1. Amazon Web Services (AWS)

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **Amazon EKS** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **ECS on EC2** | ECS `DAEMON` Service | Run `ghcr.io/karon-sh/karon-agent:latest` with `pidMode: host` across container instances. |
| **ECS Fargate / EKS Fargate** | Sidecar container | Sample: [`deploy/cloud/aws-ecs-fargate-sidecar.json`](../deploy/cloud/aws-ecs-fargate-sidecar.json) (`pidMode: task`). |
| **Amazon EC2** | Static Linux binary (`systemd` / `cron`) | Roll out via AWS Systems Manager (SSM Run Command), `scripts/install-agent.sh`, or `deploy/ansible/karon-agent.yml`. |
| **AWS Lambda** *(Serverless)* | **Agentless API Collector** *(built-in)* | Sample: [`deploy/cloud/aws-lambda-cronjob.yaml`](../deploy/cloud/aws-lambda-cronjob.yaml) — polls `lambda:ListFunctions` read-only across regions, catching EOL runtimes (`nodejs18.x`, `python3.8`, `dotnet6`), Layers, and `LastModified` age. |
| **AWS RDS / Aurora · MSK · ElastiCache · EKS** *(Managed PaaS)* | **Agentless SigV4 Collector** (`--aws-paas`) | `karon-agent --cloud-paas-only --aws-paas=eu-west-2 --once` — captures Postgres/MySQL/Kafka/Redis/Valkey/EKS engine versions, EOL status, public RDS exposure, and MSK plaintext listeners. |

### Running the Built-In AWS Lambda Collector

Grant a read-only IAM role/user `lambda:ListFunctions`, then run from any container, EC2 box, or Kubernetes CronJob:

```bash
docker run --rm \
  -e AWS_ACCESS_KEY_ID \
  -e AWS_SECRET_ACCESS_KEY \
  -e KARON_SERVER_URL="https://karon.internal:8080" \
  -e KARON_AWS_LAMBDA_REGIONS="eu-west-2,us-east-1" \
  -e KARON_AWS_LAMBDA_ONLY="true" \
  ghcr.io/karon-sh/karon-agent:latest --once
```

Or via CLI flags:
```bash
karon-agent --aws-lambda-only --aws-region=eu-west-2 \
  --server=https://karon.internal:8080 --app=aws-serverless --env=prod --once
```

---

## 2. Google Cloud Platform (GCP)

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **GKE Standard** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **GKE Autopilot** | Sidecar (`shareProcessNamespace: true`) | Add `ghcr.io/karon-sh/karon-agent:latest` sidecar to workload Pods. |
| **Compute Engine (GCE)** | Static binary (`systemd` / `cron`) | Install via GCE startup-script, OS Config VM Manager, or `deploy/ansible/karon-agent.yml`. |
| **Cloud Functions (v2) & Cloud Run** *(Serverless)* | **Agentless API Collector** *(built-in)* or sidecar | Sample: [`deploy/cloud/gcp-serverless-cronjob.yaml`](../deploy/cloud/gcp-serverless-cronjob.yaml) — automatically authenticates via GKE Workload Identity / GCE metadata server or `GCP_ACCESS_TOKEN`. |
| **Cloud SQL · Memorystore · GKE Control Plane** *(Managed PaaS)* | **Agentless REST Collector** (`--gcp-paas`) | `karon-agent --cloud-paas-only --gcp-paas=my-gcp-prod --gcp-region=europe-west2 --once` — discovers Postgres/MySQL/Redis & GKE master versions for Karon's EOL Radar. |

### Running the Built-In GCP Serverless Collector

Grant a read-only service account `roles/cloudfunctions.viewer` + `roles/run.viewer`:

```bash
# On GKE/GCE (uses Workload Identity / metadata server automatically):
karon-agent --gcp-only --gcp-project=my-gcp-project-prod --gcp-region=europe-west2 \
  --server=https://karon.internal:8080 --once

# Or from any workstation/CI via gcloud token:
docker run --rm \
  -e GCP_ACCESS_TOKEN="$(gcloud auth print-access-token)" \
  -e KARON_SERVER_URL="https://karon.internal:8080" \
  -e KARON_GCP_PROJECT="my-gcp-project-prod" \
  -e KARON_GCP_REGIONS="europe-west2,us-central1" \
  -e KARON_GCP_ONLY="true" \
  ghcr.io/karon-sh/karon-agent:latest --once
```

---

## 3. Microsoft Azure

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **Azure AKS** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **Azure VMs / VMSS** | Static binary (`systemd` / `cron`) | Deploy via Azure Custom Script Extension (`scripts/install-agent.sh`), cloud-init, or Ansible. |
| **Azure Container Apps** | Sidecar container | Sidecar snippet included in [`deploy/cloud/azure-functions-cronjob.yaml`](../deploy/cloud/azure-functions-cronjob.yaml). |
| **Azure Functions & App Service** *(Serverless)* | **Agentless ARM API Collector** *(built-in)* | Sample: [`deploy/cloud/azure-functions-cronjob.yaml`](../deploy/cloud/azure-functions-cronjob.yaml) — polls `Microsoft.Web/sites` using AKS Managed Identity IMDS (`169.254.169.254`) or `AZURE_ACCESS_TOKEN`, catching EOL `DOTNET-ISOLATED|6.0`, `NODE|18-lts`, `PYTHON|3.9`. |
| **Azure PostgreSQL · Cache for Redis · AKS** *(Managed PaaS)* | **Agentless ARM Collector** (`--azure-paas`) | `karon-agent --cloud-paas-only --azure-paas=<subscription-id> --once` — discovers managed database, cache, and AKS Kubernetes versions automatically. |

### Running the Built-In Azure Functions Collector

Grant a read-only Managed Identity / Service Principal `Reader` on the target subscription:

```bash
# On AKS / Azure VM (uses Azure IMDS Managed Identity automatically):
karon-agent --azure-only --azure-subscription=00001111-2222-3333-4444-555566667777 \
  --server=https://karon.internal:8080 --once

# Or from any workstation/CI via Azure CLI token:
docker run --rm \
  -e AZURE_ACCESS_TOKEN="$(az account get-access-token --query accessToken -o tsv)" \
  -e KARON_SERVER_URL="https://karon.internal:8080" \
  -e KARON_AZURE_SUBSCRIPTION_ID="00001111-2222-3333-4444-555566667777" \
  -e KARON_AZURE_ONLY="true" \
  ghcr.io/karon-sh/karon-agent:latest --once
```

---

## 4. VMware, Bare Metal, IBM AIX & IBM Z Mainframes

| Environment | Recommended Karon Mode | Command / Artifact |
| :--- | :--- | :--- |
| **VMware ESXi (6.0–8.0) & vCenter (6.5–8.0)** | **Agentless** read-only vSphere REST API | `karon-agent --vcenter-only --vcenter-url=https://vcenter...` (never install agents on ESXi!) |
| **RHEL 7/8/9, Oracle Linux 7/8/9, SLES 12/15, Ubuntu 18.04+** | Static zero-CGO binary (`systemd` / `cron` / Ansible) | `scripts/install-agent.sh` or `karon-agent-linux-{amd64,arm64,s390x,ppc64le}` |
| **Windows Server 2012–2025 & IIS** | Native static `.exe` (Scheduled Task / PowerShell) | `scripts/install-agent.ps1` or `karon-agent-windows-amd64.exe` (`w3wp.exe` + `applicationHost.config` + NuGet SBOM) |
| **VMware Golden Images** | Cloud-init / Packer | `deploy/vmware/cloud-init-karon.yaml`, `deploy/vmware/karon-vmware.pkr.hcl` |
| **IBM AIX 7.2 / 7.3 (`ppc64`)** | Native AIX binary (`oslevel -s` + `lslpp -Lc`) | `karon-agent-aix-ppc64` (`make build-aix`) |
| **IBM Z / LinuxONE / z/VM (`s390x`)** | Static `s390x` binary (`/proc/sysinfo` + ELF COBOL) | `karon-agent-linux-s390x` |
| **Classic IBM z/OS (CICS, COBOL, Db2, MQ)** | **Agentless** z/OSMF / Zowe REST API | `karon-agent --zosmf-only --zosmf-url=https://zosmf...:10443` |
| **Ultra-Legacy Kernel 2.6 (SLES 10, openSUSE 11.1, RHEL 5/6) & AIX 7.1** | **Agentless SSH** POSIX `/bin/sh` probe | `scripts/karon-legacy-probe.sh` |

---

## 5. Central `karon-server` Hosting & Production Configuration

- **Enterprise Production**: Run `ghcr.io/karon-sh/karon-server:latest` on a single internal VM, Docker host, or Kubernetes Deployment with `1 GiB` RAM, a persistent volume (`/data`), `KARON_ENABLE_GRYPE=true`, `KARON_API_KEY=<secret>`, and HTTPS/OIDC reverse proxy.
- **Public / Free Cloud Demo**: 1-click Docker deployment via [render.yaml](../render.yaml) (Render free tier, `KARON_ENABLE_GRYPE=false` to stay under 512 MiB RAM) or [fly.toml](../fly.toml).

### Production Environment Variables (`karon-server`)

| Env Var / Flag | Default | Purpose |
| :--- | :--- | :--- |
| `KARON_DB` / `--db` | `karon.db` | SQLite file path OR PostgreSQL DSN (`postgres://user:pass@host:5432/karon?sslmode=require`) for HA fleets (`deploy/docker-compose.postgres.yml`) |
| `KARON_LLM_API_KEY` / `KARON_LLM_ENDPOINT` | *(offline engine)* | Optional Gemini / OpenAI API key or local air-gapped Ollama endpoint for AI migration narratives (zero cmdlines/IPs sent) |
| `KARON_API_KEY` / `--api-key` | *(none)* | Required Bearer token for agent `POST /api/v1/snapshots` (constant-time compared) |
| `KARON_READ_API_KEY` / `--read-api-key` | *(none)* | Optional Bearer token guarding read APIs, `/metrics`, and manual CVE sync (`/healthz` stays open) |
| `KARON_GOOGLE_CLIENT_ID` / `KARON_GOOGLE_CLIENT_SECRET` | *(demo / open)* | Enable built-in Google Workspace OAuth2/OIDC SSO (`/auth/google/login`, HMAC-SHA256 HttpOnly cookie). Leave unset to keep zero-login Demo Mode |
| `KARON_GOOGLE_ALLOWED_DOMAINS` | *(any Google)* | Optional comma-separated allow-list of Google Workspace domains (e.g. `example.org,subsidiary.com`) |
| `KARON_GOOGLE_REDIRECT_URL` / `KARON_SESSION_SECRET` | *(auto)* | Explicit OAuth callback URL (`https://karon.example.org/auth/google/callback`) & 32-byte HMAC session signing secret |
| `KARON_CORS_ORIGIN` / `--cors-origin` | *(disabled)* | Explicit `Access-Control-Allow-Origin` header (empty = strict same-origin) |
| `KARON_WEBHOOK_URL` / `--webhook-url` | *(none)* | Slack / MS Teams / JSON webhook URL for deduplicated new `CRITICAL` & **CISA KEV** alerts |
| `KARON_POD_TTL` / `--pod-ttl` | `2h` | Auto-prune terminated ephemeral `kubernetes` / `docker` pods (`0` disables; disabled with `--seed-demo`) |
| `KARON_HOST_TTL` / `--host-ttl` | `72h` | Auto-prune decommissioned VMs / bare-metal hosts (`0` disables; disabled with `--seed-demo`) |
| `KARON_SNAPSHOT_RETENTION` / `--snapshot-retention` | `168h` | Historical snapshot retention (always keeps latest snapshot per app/host; identical SBOMs are SHA-256 deduplicated) |
| `KARON_ENABLE_GRYPE` / `--enable-grype` | `true` | Enable Anchore Grype distro/NVD matching alongside OSV.dev & CISA KEV |

- **Observability**: Point Prometheus at `GET /metrics` (`karon_apps_total`, `karon_hosts_total`, `karon_eol_processes_total`, `karon_kev_vulnerabilities_total`, `karon_vulnerabilities_total{severity="..."}`, `karon_snapshots_ingested_total`).
- **Agent mTLS**: On `karon-agent`, configure `KARON_CA_CERT`, `KARON_CLIENT_CERT`, and `KARON_CLIENT_KEY` (or YAML `tls:`) for corporate PKI and mutual TLS.
