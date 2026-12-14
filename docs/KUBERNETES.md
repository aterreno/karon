# Running Karon on Kubernetes (EKS · GKE · AKS · OpenShift · kind)

Karon publishes multi-arch (`linux/amd64`, `linux/arm64`) public Docker images to GitHub Container Registry:

- **Central Server + Web UI + Grype**: `ghcr.io/aterreno/karon-server:latest`
- **Discovery Agent + Syft**: `ghcr.io/aterreno/karon-agent:latest`

---

## Architecture in Kubernetes

Karon supports **two deployment patterns** depending on your cluster security posture:

| Mode | Best For | How It Works | Trade-offs |
| :--- | :--- | :--- | :--- |
| **1. Node DaemonSet (`hostPID: true`)** *(Recommended)* | **EKS, GKE Standard, AKS, OpenShift, bare-metal K8s** | 1 read-only pod per node inspects all container processes via `/proc/<pid>/root` + Anchore Syft. Zero changes to application deployments. | Requires `privileged` Pod Security label on `karon-system` namespace (or OpenShift `privileged` SCC). |
| **2. Pod Sidecar (`shareProcessNamespace: true`)** | **GKE Autopilot, AWS Fargate, restricted clusters** | Add `ghcr.io/aterreno/karon-agent:latest` as a tiny sidecar (`~8 MiB` RAM) sharing the pod PID namespace. | Requires no node-level privileges, but added per Deployment spec. |

---

## Quick Deploy (DaemonSet + Central Server)

### 1. Deploy `karon-server` (with 5 GiB PVC + Grype enabled)

```bash
kubectl apply -f https://raw.githubusercontent.com/aterreno/karon/main/deploy/k8s/server.yaml
kubectl -n karon-system rollout status deploy/karon-server
```

### 2. Deploy `karon-agent` DaemonSet across every node

```bash
kubectl apply -f https://raw.githubusercontent.com/aterreno/karon/main/deploy/k8s/daemonset.yaml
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
      image: ghcr.io/aterreno/karon-agent:latest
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

## Hardening & Security Checklist

1. **Authenticate agent ingestion**: Create a shared Bearer token Secret and wire `KARON_API_KEY` on both `karon-server` and `karon-agent`:
   ```bash
   kubectl -n karon-system create secret generic karon-auth --from-literal=api-key="$(openssl rand -hex 24)"
   ```
2. **Expose UI via Ingress + TLS + SSO**: Put `karon-server` behind your corporate Ingress / OAuth2 Proxy (OIDC/SAML).
3. **App Attribution on Shared Nodes**: Configure `app_mappings` in `karon-agent-config` ConfigMap to map served paths or command substrings to named apps — any unmatched process automatically appears under **Shadow / Unmapped** in Karon's **Legacy & EOL Radar**.
