# Running Karon on Kubernetes (EKS · GKE · AKS · OpenShift · kind)

Karon publishes multi-arch (`linux/amd64`, `linux/arm64`) public Docker images to GitHub Container Registry:

- **Central Server + Web UI + Grype**: `ghcr.io/karon-sh/karon-server:latest`
- **Discovery Agent + Syft**: `ghcr.io/karon-sh/karon-agent:latest`

---

## Architecture in Kubernetes

Karon supports **two deployment patterns** depending on your cluster security posture:

| Mode | Best For | How It Works | Trade-offs |
| :--- | :--- | :--- | :--- |
| **1. Node DaemonSet (`hostPID: true`)** *(Recommended)* | **EKS, GKE Standard, AKS, OpenShift, bare-metal K8s** | 1 read-only pod per node inspects all container processes via `/proc/<pid>/root` + Anchore Syft. Zero changes to application deployments. | Requires `privileged` Pod Security label on `karon-system` namespace (or OpenShift `privileged` SCC). |
| **2. Pod Sidecar (`shareProcessNamespace: true`)** | **GKE Autopilot, AWS Fargate, restricted clusters** | Add `ghcr.io/karon-sh/karon-agent:latest` as a tiny sidecar (`~8 MiB` RAM) sharing the pod PID namespace. | Requires no node-level privileges, but added per Deployment spec. |

---

## Quick Deploy Option A: Official Helm Chart (Recommended)

Deploy `karon-server` (non-root `UID 10001`, SQLite PVC or multi-replica HA PostgreSQL with advisory locks + optional mTLS + Enterprise OIDC SSO + OTLP) and the zero-config `hostPID: true` `karon-agent` DaemonSet (automatic `/proc/<pid>/cgroup` pod/label/digest attribution via minimal read-only `ClusterRole`) in one command:

```bash
# Single-node SQLite + Zero-Config Pod-Attributing DaemonSet:
helm upgrade --install karon ./deploy/helm/karon \
  -n karon-system --create-namespace

# Production HA with PostgreSQL + mTLS + Enterprise OIDC SSO (Entra ID / Okta / Google) + OTLP:
helm upgrade --install karon ./deploy/helm/karon \
  -n karon-system --create-namespace \
  --set server.replicas=2 \
  --set server.storage.type=postgres \
  --set server.storage.existingSecret=karon-pg-secret \
  --set server.tls.enabled=true \
  --set server.tls.existingSecret=karon-tls \
  --set server.tls.requireAgentMtls=true \
  --set server.auth.oidc.enabled=true \
  --set server.auth.oidc.issuer="https://login.microsoftonline.com/<TENANT_ID>/v2.0" \
  --set server.auth.oidc.existingSecret=karon-oidc-sso \
  --set server.auth.oidc.allowedDomains="example.org" \
  --set server.podDisruptionBudget.enabled=true \
  --set server.serviceMonitor.enabled=true
```

All container images (`ghcr.io/karon-sh/karon-server` & `ghcr.io/karon-sh/karon-agent`) are signed with keyless **Sigstore Cosign** in GitHub Actions:

```bash
cosign verify \
  --certificate-identity-regexp='https://github\.com/karon-sh/karon/.*' \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  ghcr.io/karon-sh/karon-server:latest
```

---

## Quick Deploy Option B: Raw Manifests (DaemonSet + Central Server)

### 1. Deploy `karon-server` (with 5 GiB PVC + Grype enabled)

```bash
kubectl apply -f https://raw.githubusercontent.com/karon-sh/karon/main/deploy/k8s/server.yaml
kubectl -n karon-system rollout status deploy/karon-server
```

### 2. Deploy `karon-agent` DaemonSet across every node

```bash
kubectl apply -f https://raw.githubusercontent.com/karon-sh/karon/main/deploy/k8s/daemonset.yaml
kubectl -n karon-system rollout status ds/karon-agent
```

### 3. Open the Live Console

```bash
kubectl -n karon-system port-forward svc/karon-server 8080:8080
# Open http://localhost:8080/app
```

---

## Provider-Specific Notes

### Amazon EKS
- Works out of the box with `deploy/k8s/daemonset.yaml` on Managed Node Groups and Karpenter nodes (`amd64` & Graviton `arm64`).
- To also discover **AWS Lambda** functions from inside EKS, attach an IRSA role with `lambda:ListFunctions` to a single `karon-agent --aws-lambda-only --aws-region=eu-west-2` Deployment.
- For **EKS Fargate** pods (no DaemonSets), use Sidecar Mode (`shareProcessNamespace: true`).

### Google GKE
- **GKE Standard**: `deploy/k8s/daemonset.yaml` works directly.
- **GKE Autopilot**: Autopilot blocks `hostPID: true`; use Sidecar Mode (`shareProcessNamespace: true`) in workload specs.

### Azure AKS
- `deploy/k8s/daemonset.yaml` works directly on Linux node pools (tolerations handle spot/tainted pools automatically).

### Red Hat OpenShift
Grant the `karon-agent` ServiceAccount permission to read host PIDs:
```bash
oc adm policy add-scc-to-user privileged -z karon-agent -n karon-system
kubectl apply -f deploy/k8s/daemonset.yaml
```

### Local Testing (`kind`)
```bash
make dev-lab   # Terminal 1: starts karon-server on :8080
make k8s-lab   # Terminal 2: creates kind cluster + DaemonSet + demo Node/Python pods
```

---

## Sidecar Mode Example (GKE Autopilot / AWS Fargate / Restricted PSA)

```yaml
spec:
  shareProcessNamespace: true
  containers:
    - name: my-service
      image: my-org/payments-api:1.4.2
    - name: karon-agent
      image: ghcr.io/karon-sh/karon-agent:latest
      env:
        - name: KARON_SERVER_URL
          value: "https://karon.internal:8080"
        - name: KARON_APP_NAME
          value: "payments-api"
        - name: KARON_ENV
          value: "prod"
        - name: KARON_TEAM
          value: "payments-eng"
      resources:
        requests: { cpu: 15m, memory: 24Mi }
        limits:   { cpu: 100m, memory: 128Mi }
```

---

## Hardening, Observability & Security Checklist

1. **Authenticate agent ingestion & read APIs (constant-time Bearer auth)**: Create a Secret with separate ingest (`KARON_API_KEY`) and optional read/metrics (`KARON_READ_API_KEY`) tokens:
   ```bash
   kubectl -n karon-system create secret generic karon-auth \
     --from-literal=api-key="$(openssl rand -hex 24)" \
     --from-literal=read-api-key="$(openssl rand -hex 24)"
   ```
2. **Corporate PKI & mTLS**: Mount your internal CA and client certs into `karon-agent` and set `KARON_CA_CERT`, `KARON_CLIENT_CERT`, and `KARON_CLIENT_KEY`. Process command-line secrets (`-D...Password=`, URL credentials, `--token`) are automatically redacted on the agent before transmission.
3. **Ephemeral Pod & Snapshot Retention**: `karon-server` automatically prunes terminated K8s/Docker pods after `KARON_POD_TTL` (default `2h`), decommissioned VMs after `KARON_HOST_TTL` (default `72h`), and old snapshots after `KARON_SNAPSHOT_RETENTION` (default `168h`), while deduplicating unchanged SBOMs via SHA-256.
4. **Prometheus Scraping & Webhook Alerting**:
   - Scrape `GET /metrics` (Prometheus text exposition format) for `karon_eol_processes_total`, `karon_kev_vulnerabilities_total`, `karon_vulnerabilities_total{severity="CRITICAL"}`, and `karon_snapshots_ingested_total`.
   - Set `KARON_WEBHOOK_URL` on `karon-server` to dispatch deduplicated Slack/Teams/JSON alerts whenever new `CRITICAL` or actively exploited **CISA KEV** vulnerabilities are detected.
5. **Built-in Google Workspace SSO (OIDC) & CORS**: Set `KARON_GOOGLE_CLIENT_ID`, `KARON_GOOGLE_CLIENT_SECRET`, `KARON_SESSION_SECRET`, and `KARON_GOOGLE_ALLOWED_DOMAINS` (or enable `server.auth.google.enabled=true` in the Helm chart) for built-in Google OAuth2/OIDC sign-in — or place `karon-server` behind your corporate Ingress / OAuth2 Proxy (OIDC/SAML). When OIDC env vars are unset, anonymous **Demo Mode** remains open out of the box. Cross-origin CORS is disabled by default unless `KARON_CORS_ORIGIN` is explicitly set.
6. **App Attribution on Shared Nodes**: Configure `app_mappings` in `karon-agent-config` ConfigMap to map served paths or command substrings to named apps — any unmatched process automatically appears under **Shadow / Unmapped** in Karon's **Legacy & EOL Radar**.
