# Multi-Cloud, Serverless & Hybrid Deployment Guide

Karon is designed to map **your entire estate into a single inventory** — whether a workload runs in AWS, GCP, Azure, Kubernetes, VMware, bare metal, IBM AIX, or IBM Z mainframes.

All collectors (host daemons, Kubernetes DaemonSets, sidecars, agentless cloud/hypervisor/mainframe pollers, and ultra-legacy SSH probes) emit the **exact same gzipped `Snapshot` + CycloneDX 1.5 SBOM JSON** to `POST /api/v1/snapshots`.

---

## Public Container Images (GHCR)

Multi-arch (`linux/amd64` + `linux/arm64`) images are published automatically on every release and `main` build:

```bash
docker pull ghcr.io/aterreno/karon-server:latest
docker pull ghcr.io/aterreno/karon-agent:latest
```

---

## 1. Amazon Web Services (AWS)

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **Amazon EKS** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **ECS on EC2** | ECS `DAEMON` Service | Run `ghcr.io/aterreno/karon-agent:latest` with `pidMode: host` across container instances. |
| **ECS Fargate / EKS Fargate** | Sidecar container | Add `karon-agent` sidecar with `pidMode: task` / `shareProcessNamespace: true`. |
| **Amazon EC2** | Static Linux binary (`systemd` / `cron`) | Roll out via AWS Systems Manager (SSM Run Command), `scripts/install-agent.sh`, or `deploy/ansible/karon-agent.yml`. |
| **AWS Lambda** *(Serverless)* | **Agentless API Collector** *(built-in)* | Poll `lambda:ListFunctions` read-only across regions — catches EOL runtimes (`nodejs18.x`, `python3.8`, `dotnet6`), Layers, and LastModified age with **zero cold-start impact**! |

### Running the Built-In AWS Lambda Collector

Grant a read-only IAM role/user `lambda:ListFunctions`, then run from any container, EC2 box, or Kubernetes CronJob:

```bash
docker run --rm \
  -e AWS_ACCESS_KEY_ID \
  -e AWS_SECRET_ACCESS_KEY \
  -e KARON_SERVER_URL="https://karon.internal:8080" \
  -e KARON_AWS_LAMBDA_REGIONS="eu-west-2,us-east-1" \
  -e KARON_AWS_LAMBDA_ONLY="true" \
  ghcr.io/aterreno/karon-agent:latest --once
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
| **GKE Autopilot** | Sidecar (`shareProcessNamespace: true`) | Add `ghcr.io/aterreno/karon-agent:latest` sidecar to workload Pods. |
| **Compute Engine (GCE)** | Static binary (`systemd` / `cron`) | Install via GCE startup-script, OS Config VM Manager, or `deploy/ansible/karon-agent.yml`. |
| **Cloud Run** | Sidecar container (multi-container Cloud Run) | Add `karon-agent` sidecar in the Cloud Run service spec pointing at central `karon-server`. |

---

## 3. Microsoft Azure

| Compute Service | Recommended Karon Mode | How to Deploy |
| :--- | :--- | :--- |
| **Azure AKS** | DaemonSet (`hostPID: true`) | `kubectl apply -f deploy/k8s/daemonset.yaml` ([Kubernetes Guide](./KUBERNETES.md)) |
| **Azure VMs / VMSS** | Static binary (`systemd` / `cron`) | Deploy via Azure Custom Script Extension (`scripts/install-agent.sh`), cloud-init, or Ansible. |
| **Azure Container Apps** | Sidecar container | Add `ghcr.io/aterreno/karon-agent:latest` to the Container App revision alongside your workload container. |

---

## 4. VMware, Bare Metal, IBM AIX & IBM Z Mainframes

| Environment | Recommended Karon Mode | Command / Artifact |
| :--- | :--- | :--- |
| **VMware ESXi (6.0–8.0) & vCenter (6.5–8.0)** | **Agentless** read-only vSphere REST API | `karon-agent --vcenter-only --vcenter-url=https://vcenter...` (never install agents on ESXi!) |
| **RHEL 7/8/9, Oracle Linux 7/8/9, SLES 12/15, Ubuntu 18.04+** | Static zero-CGO binary (`systemd` / `cron` / Ansible) | `scripts/install-agent.sh` or `karon-agent-linux-{amd64,arm64,s390x,ppc64le}` |
| **VMware Golden Images** | Cloud-init / Packer | `deploy/vmware/cloud-init-karon.yaml`, `deploy/vmware/karon-vmware.pkr.hcl` |
| **IBM AIX 7.2 / 7.3 (`ppc64`)** | Native AIX binary (`oslevel -s` + `lslpp -Lc`) | `karon-agent-aix-ppc64` (`make build-aix`) |
| **IBM Z / LinuxONE / z/VM (`s390x`)** | Static `s390x` binary (`/proc/sysinfo` + ELF COBOL) | `karon-agent-linux-s390x` |
| **Classic IBM z/OS (CICS, COBOL, Db2, MQ)** | **Agentless** z/OSMF / Zowe REST API | `karon-agent --zosmf-only --zosmf-url=https://zosmf...:10443` |
| **Ultra-Legacy Kernel 2.6 (SLES 10, openSUSE 11.1, RHEL 5/6) & AIX 7.1** | **Agentless SSH** POSIX `/bin/sh` probe | `scripts/karon-legacy-probe.sh` |

---

## 5. Central `karon-server` Hosting Recommendations

- **Enterprise Production**: Run `ghcr.io/aterreno/karon-server:latest` on a single internal VM, Docker host, or Kubernetes Deployment with `1 GiB` RAM, a persistent volume (`/data`), `KARON_ENABLE_GRYPE=true`, `KARON_API_KEY=<secret>`, and HTTPS/OIDC reverse proxy.
- **Public / Free Cloud Demo**: 1-click Docker deployment via [render.yaml](../render.yaml) (Render free tier, `KARON_ENABLE_GRYPE=false` to stay under 512 MiB RAM) or [fly.toml](../fly.toml).
