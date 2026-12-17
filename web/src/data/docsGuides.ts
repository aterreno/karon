export interface DocCodeBlock {
  label: string;
  language: string;
  code: string;
}

export interface DocSection {
  id: string;
  title: string;
  summary: string;
  callout?: {
    tone: 'tip' | 'warning' | 'security';
    title: string;
    body: string;
  };
  bullets?: string[];
  codeBlocks?: DocCodeBlock[];
}

export interface DocTable {
  title: string;
  headers: string[];
  rows: string[][];
}

export interface DocGuide {
  slug: string;
  category:
    | 'Start Here'
    | 'Deployment Playbooks'
    | 'Enterprise & Legacy'
    | 'Integrations & Automation'
    | 'Operations & Security';
  title: string;
  shortTitle: string;
  subtitle: string;
  readTime: string;
  audiences: string[];
  table?: DocTable;
  sections: DocSection[];
  verifyChecklist: string[];
  demoTab?: string;
}

export const DOC_GUIDES: DocGuide[] = [
  {
    slug: 'getting-started',
    category: 'Start Here',
    title: 'Quick Start, Dry-Run & Local Multi-Runtime Labs',
    shortTitle: 'Quick Start & Local Labs',
    subtitle:
      'Inspect a live host safely in 60 seconds without sending data anywhere, then boot a full local server + live Node.js, Python, Go, Kubernetes, VM, or IBM Z lab.',
    readTime: '3 min',
    audiences: ['Platform Eng', 'SRE', 'AppSec', 'Developers'],
    table: {
      title: 'Choose Your Fastest Evaluation Path',
      headers: ['Path', 'Time', 'Requirements', 'What You Get'],
      rows: [
        ['1. Agent --dry-run', '30 sec', 'curl (or Go)', 'Prints redacted JSON snapshot of your machine locally — sends zero network traffic.'],
        ['2. Docker Single Command', '1 min', 'Docker', 'Full karon-server + Web UI + Grype + realistic enterprise demo data at localhost:8080.'],
        ['3. Local Multi-Runtime Lab', '2 min', 'Go + Node + Python', 'Live Node.js, Python 3 & Go processes crawled by karon-agent in real time (make dev-lab).'],
        ['4. Full Fleet Labs', '5 min', 'Docker / kind / Lima', 'Real local Kubernetes DaemonSet, Ubuntu Linux VM, and s390x compiled COBOL + z/OSMF labs.'],
      ],
    },
    sections: [
      {
        id: 'dry-run',
        title: '1. Zero-Risk Host Dry-Run (Sends Nothing)',
        summary:
          'Before installing anything across production hosts, prove to your security team what Karon collects. Every command-line password, token, and DB credential is scrubbed on-host before JSON is even printed.',
        callout: {
          tone: 'security',
          title: 'Strictly Read-Only & Secret-Redacted',
          body: 'karon-agent never modifies files, never attaches ptrace debuggers, and never signals workloads. Flags like -Ddb.password=, --token, and postgres://user:pass@ are replaced with [REDACTED] on the host.',
        },
        codeBlocks: [
          {
            label: 'Linux (amd64 / arm64) — Zero-install binary dry-run',
            language: 'bash',
            code: `ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
curl -fsSL -o /tmp/karon-agent \\
  "https://github.com/karon-sh/karon/releases/latest/download/karon-agent-linux-\${ARCH}"
chmod +x /tmp/karon-agent

# Inspects live processes, served folders, TLS certs, & CycloneDX SBOM locally (sends NOTHING):
/tmp/karon-agent --once --dry-run --app="sandbox-host" --env="dev" --team="platform-eng"`,
          },
          {
            label: 'macOS (Apple Silicon) — Zero-Go binary OR Go install (works even if ~/go/bin is not in PATH)',
            language: 'bash',
            code: `# Option A — Direct macOS binary (no Go required):
curl -fsSL -o /tmp/karon-agent \\
  https://github.com/karon-sh/karon/releases/latest/download/karon-agent-darwin-arm64
chmod +x /tmp/karon-agent
/tmp/karon-agent --once --dry-run --app="my-workstation" --env="dev"

# Option B — Via Go (uses full GOPATH/bin path so zsh/bash always finds it):
go install github.com/karon-sh/karon/cmd/karon-agent@latest
"$(go env GOPATH)/bin/karon-agent" --once --dry-run --app="my-workstation" --env="dev"`,
          },
        ],
      },
      {
        id: 'docker-quickstart',
        title: '2. Boot Central Server with Public Multi-Arch GHCR Image',
        summary:
          'Start karon-server in one command using the Cosign-signed multi-arch image (linux/amd64 & linux/arm64) with embedded SQLite, React console, OSV.dev, CISA KEV, FIRST.org EPSS, and Anchore Grype.',
        codeBlocks: [
          {
            label: 'Start karon-server with sample estate data',
            language: 'bash',
            code: `docker run -d --name karon-server -p 8080:8080 \\
  -e KARON_SEED_DEMO=true \\
  -e KARON_ENABLE_GRYPE=true \\
  ghcr.io/karon-sh/karon-server:latest

# Open http://localhost:8080/app`,
          },
        ],
      },
      {
        id: 'local-labs',
        title: '3. Run Real Local Multi-Runtime, K8s, VM & Mainframe Labs',
        summary:
          'Clone the repo to run genuine live services (Node.js, Python 3, Go, Linux containers with Syft+Grype, kind K8s cluster, Ubuntu Lima VM, and QEMU s390x compiled COBOL + z/OSMF emulator).',
        codeBlocks: [
          {
            label: 'Interactive multi-runtime dev lab',
            language: 'bash',
            code: `git clone https://github.com/karon-sh/karon.git
cd karon
brew bundle          # optional on macOS: installs Go, Node, Syft, Grype, kind, Lima
make dev-lab         # karon-server + live Node, Python & Go workloads + karon-agent

# Additional realistic local test labs ($0 — zero cloud spend):
make mock-prod       # Full Fake Enterprise Prod: Postgres 16 + mTLS + Grype/Syft + 3 live apps + Mock Slack/ServiceNow/DX + Prometheus
make mock-prod-verify && make mock-prod-drift   # End-to-end assertions + live drift injection
make docker-lab      # Alpine Linux containers + Anchore Syft + Anchore Grype
make k8s-lab         # Real local kind Kubernetes cluster + hostPID DaemonSet
make vm-lab          # Real Ubuntu 24.04 Lima VM with backdated 2021 legacy service
make mainframe-lab   # Real linux/s390x compiled COBOL daemon + z/OSMF REST emulator
make test-guides     # Spins up clean Docker/Linux/Postgres/Helm/Cosign boxes to verify ALL guides & tears down`,
          },
        ],
      },
      {
        id: 'app-mappings',
        title: '4. Configure app_mappings to Expose Shadow IT',
        summary:
          'Shared VMs and Kubernetes nodes often run multiple applications. Declare expected path prefixes or command matchers in agent.yaml — anything running outside your known mappings is automatically tagged Shadow / Unmapped in Legacy & EOL Radar.',
        codeBlocks: [
          {
            label: '/etc/karon/agent.yaml',
            language: 'yaml',
            code: `server_url: "https://karon.internal:8080"
api_key: "\${KARON_API_KEY}"
interval: 300s
app:
  name: "shared-commerce-vm"
  environment: "prod"
  team: "commerce-platform"
  owner: "oncall@example.org"
  business_unit: "Digital Commerce"
  criticality: "tier-1"
app_mappings:
  - path_prefix: "/opt/checkout-api"
    app_name: "checkout-api"
  - path_prefix: "/var/www/partner-portal"
    app_name: "partner-portal-spa"
  - cmd_contains: "catalina.base=/opt/tomcat-erp"
    app_name: "warehouse-erp-legacy"
scan:
  scan_os_packages: true
  scan_served_dirs: true
  scan_tls_certs: true
  use_syft: true`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Confirm HTTP 200 on http://localhost:8080/healthz and open /app to see discovered apps.',
      'Check that served_dir shows the real application root (e.g. /opt/checkout-api) and not just /usr/bin/java.',
      'Open Legacy & EOL Radar and Change Timeline to verify EOL flags, deployment age, and drift events.',
    ],
    demoTab: 'overview',
  },
  {
    slug: 'kubernetes',
    category: 'Deployment Playbooks',
    title: 'Kubernetes & Official Helm Chart (EKS · GKE · AKS · OpenShift)',
    shortTitle: 'Kubernetes & Helm',
    subtitle:
      'Deploy karon-server (SQLite PVC or HA multi-replica PostgreSQL + Google SSO) and the read-only hostPID karon-agent DaemonSet across every node with zero application changes.',
    readTime: '5 min',
    audiences: ['Kubernetes Admins', 'Platform Eng', 'SRE'],
    table: {
      title: 'DaemonSet vs. Pod Sidecar Pattern',
      headers: ['Mode', 'Best For', 'How It Works', 'Trade-Offs'],
      rows: [
        [
          'Node DaemonSet (hostPID: true)',
          'EKS, GKE Standard, AKS, OpenShift, bare-metal K8s',
          '1 read-only pod per node inspects all container PIDs via /proc/<pid>/root + Anchore Syft. Zero changes to workload YAML.',
          'Requires privileged Pod Security Admission on karon-system namespace (or OpenShift privileged SCC).',
        ],
        [
          'Pod Sidecar (shareProcessNamespace: true)',
          'GKE Autopilot, AWS EKS Fargate, strict PSA clusters',
          'Tiny ~8 MiB karon-agent sidecar shares PID namespace with the app container.',
          'Zero node privileges required; added per Deployment template.',
        ],
      ],
    },
    sections: [
      {
        id: 'helm-install',
        title: '1. Recommended: Deploy with Official Helm Chart',
        summary:
          'The chart in deploy/helm/karon/ packages both karon-server and the karon-agent DaemonSet, supporting single-node SQLite or multi-replica PostgreSQL HA, Google Workspace OIDC SSO, Prometheus scrape annotations, and AI Modernization LLM secrets.',
        codeBlocks: [
          {
            label: 'Single-node SQLite + Node DaemonSet (Cosign-signed OCI Helm chart — zero git clone)',
            language: 'bash',
            code: `helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon \\
  -n karon-system --create-namespace

kubectl -n karon-system rollout status deploy/karon-server ds/karon-agent`,
          },
          {
            label: 'Production HA: External PostgreSQL + Enterprise OIDC SSO (Entra ID / Okta / Google) + mTLS',
            language: 'bash',
            code: `# 1. Create Kubernetes Secrets (never store credentials in values.yaml)
kubectl -n karon-system create secret generic karon-pg-secret \\
  --from-literal=postgres-dsn="postgres://karon:STRONG_PASS@pg.internal:5432/karon?sslmode=require"

kubectl -n karon-system create secret generic karon-oidc-sso \\
  --from-literal=oidc-client-id="YOUR_OIDC_CLIENT_ID" \\
  --from-literal=oidc-client-secret="YOUR_OIDC_CLIENT_SECRET" \\
  --from-literal=session-secret="$(openssl rand -hex 32)"

# 2. Install HA release (2 non-root replicas with Postgres advisory locks, zero-config K8s pod attribution & mTLS)
helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon \\
  -n karon-system \\
  --set server.replicas=2 \\
  --set server.storage.type=postgres \\
  --set server.storage.existingSecret=karon-pg-secret \\
  --set server.tls.enabled=true \\
  --set server.tls.existingSecret=karon-tls \\
  --set server.tls.requireAgentMtls=true \\
  --set server.auth.oidc.enabled=true \\
  --set server.auth.oidc.issuer="https://login.microsoftonline.com/<TENANT_ID>/v2.0" \\
  --set server.auth.oidc.existingSecret=karon-oidc-sso \\
  --set server.auth.oidc.allowedDomains="example.org" \\
  --set server.podDisruptionBudget.enabled=true \\
  --set server.serviceMonitor.enabled=true`,
          },
        ],
      },
      {
        id: 'raw-manifests',
        title: '2. Alternative: Raw Manifests & OpenShift SCC',
        summary:
          'Prefer plain kubectl manifests or GitOps (Argo CD / Flux)? Apply deploy/k8s/server.yaml and deploy/k8s/daemonset.yaml directly.',
        callout: {
          tone: 'tip',
          title: 'Red Hat OpenShift Clusters',
          body: 'Grant the karon-agent ServiceAccount the privileged SCC once before applying the DaemonSet: oc adm policy add-scc-to-user privileged -z karon-agent -n karon-system',
        },
        codeBlocks: [
          {
            label: 'Plain kubectl deploy',
            language: 'bash',
            code: `kubectl apply -f https://raw.githubusercontent.com/karon-sh/karon/main/deploy/k8s/server.yaml
kubectl apply -f https://raw.githubusercontent.com/karon-sh/karon/main/deploy/k8s/daemonset.yaml

# Open console locally via port-forward:
kubectl -n karon-system port-forward svc/karon-server 8080:8080`,
          },
        ],
      },
      {
        id: 'sidecar-mode',
        title: '3. Sidecar Mode (GKE Autopilot & AWS Fargate)',
        summary:
          'On serverless Kubernetes control planes that prohibit hostPID DaemonSets, attach karon-agent as a read-only sidecar sharing the pod PID namespace.',
        codeBlocks: [
          {
            label: 'Deployment pod spec snippet',
            language: 'yaml',
            code: `spec:
  shareProcessNamespace: true
  containers:
    - name: payments-api
      image: my-registry/payments-api:2.4.1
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
        - name: KARON_API_KEY
          valueFrom:
            secretKeyRef:
              name: karon-agent-auth
              key: api-key
      resources:
        requests: { cpu: 15m, memory: 24Mi }
        limits:   { cpu: 100m, memory: 128Mi }`,
          },
        ],
      },
      {
        id: 'cosign-verify',
        title: '4. Verify Signed Container Images (Keyless Sigstore Cosign)',
        summary:
          'Every multi-arch GHCR image and GitHub Release checksum bundle is cryptographically signed in GitHub Actions via keyless Sigstore Cosign.',
        codeBlocks: [
          {
            label: 'Verify image signature before admission',
            language: 'bash',
            code: `cosign verify \\
  --certificate-identity-regexp='https://github\\.com/karon-sh/karon/.*' \\
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \\
  ghcr.io/karon-sh/karon-server:latest

cosign verify \\
  --certificate-identity-regexp='https://github\\.com/karon-sh/karon/.*' \\
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \\
  ghcr.io/karon-sh/karon-agent:latest`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'kubectl -n karon-system logs -l app.kubernetes.io/component=agent --tail=30 shows discovered processes & SBOM components.',
      'kubectl -n karon-system get pods confirms karon-agent pods stay under ~20 MiB RSS.',
      'Scrape /metrics on karon-server:8080 to confirm Prometheus ingestion gauges.',
    ],
    demoTab: 'hosts',
  },
  {
    slug: 'linux-legacy',
    category: 'Deployment Playbooks',
    title: 'Linux VMs, Bare Metal & Ultra-Legacy (RHEL · SLES · OL · Kernel 2.6)',
    shortTitle: 'Linux VMs & Ultra-Legacy',
    subtitle:
      'Roll out a ~8 MiB static zero-glibc binary across RHEL 7/8/9, SLES 12/15, Oracle Linux, Debian, Ubuntu, and Alpine — plus a zero-dependency SSH POSIX probe for Kernel 2.6 boxes nobody wants to touch.',
    readTime: '5 min',
    audiences: ['Linux Sysadmins', 'Infra Ops', 'Security'],
    table: {
      title: 'Which Linux Collector Fits Each Estate Tier?',
      headers: ['OS Generation', 'Recommended Mode', 'Footprint', 'Notes'],
      rows: [
        ['RHEL 7/8/9, SLES 12/15, OL 7/8/9, Ubuntu 18.04+, Debian, Alpine', 'Static binary (systemd or cron)', '<10 MiB RAM, 0.00% idle CPU', 'Zero glibc/Docker/Syft required. Supports amd64, arm64, s390x, ppc64le.'],
        ['Air-Gapped / High-Change-Control VMs', 'Zero-daemon cron (--once)', 'Runs 1–2s every 15m then exits', 'Zero persistent background daemon process.'],
        ['Kernel 2.6 (SLES 10, openSUSE 11.1, RHEL 5/6) & AIX 7.1', 'Agentless SSH POSIX probe', 'Zero bytes installed on host', 'Streams scripts/karon-legacy-probe.sh over read-only SSH.'],
      ],
    },
    sections: [
      {
        id: 'one-line-linux',
        title: '1. One-Line Hardened Systemd / Cron Install',
        summary:
          'scripts/install-agent.sh detects CPU architecture (amd64, arm64, s390x, ppc64le), downloads the static binary, writes /etc/karon/agent.yaml (chmod 0640), creates an unprivileged karon user, and activates the hardened systemd unit (CPUQuota=10%, MemoryMax=128M, Nice=19, IOSchedulingClass=idle).',
        codeBlocks: [
          {
            label: 'Standard Linux VM / Bare-Metal install (https://karon.sh/install.sh)',
            language: 'bash',
            code: `curl -fsSL https://karon.sh/install.sh | \\
  sudo KARON_SERVER_URL="https://karon.internal:8080" \\
       KARON_API_KEY="your-ingest-token" \\
       KARON_APP_NAME="warehouse-erp" \\
       KARON_ENV="prod" \\
       KARON_TEAM="supply-chain" \\
       sh`,
          },
          {
            label: 'Zero-daemon cron mode (strictest legacy change boards)',
            language: 'bash',
            code: `curl -fsSL https://karon.sh/install.sh | \\
  sudo KARON_MODE=cron \\
       KARON_SERVER_URL="https://karon.internal:8080" \\
       KARON_APP_NAME="warehouse-erp" \\
       KARON_ENV="prod" \\
       sh`,
          },
        ],
      },
      {
        id: 'ansible-fleet',
        title: '2. Roll Out to 100s of VMs via Ansible or Golden Images',
        summary:
          'Use the built-in Ansible playbook (deploy/ansible/karon-agent.yml), Packer template (deploy/vmware/karon-vmware.pkr.hcl), or cloud-init snippet (deploy/vmware/cloud-init-karon.yaml) for fleet-wide standardization.',
        codeBlocks: [
          {
            label: 'Ansible fleet rollout',
            language: 'bash',
            code: `ansible-playbook -i inventory/prod.ini deploy/ansible/karon-agent.yml \\
  -e karon_server_url="https://karon.internal:8080" \\
  -e karon_api_key="\$KARON_API_KEY" \\
  -e karon_env="prod"`,
          },
        ],
      },
      {
        id: 'kernel-26',
        title: '3. Ultra-Legacy Kernel 2.6 (SLES 10, openSUSE 11.1, RHEL 5/6) & AIX 7.1',
        summary:
          'Modern Go binaries require Linux kernel >= 3.2. For 15-year-old boxes running Kernel 2.6 or AIX 7.1, never compile or install anything on the host — run scripts/karon-legacy-probe.sh over read-only SSH from a jump box and pipe the JSON straight into karon-server.',
        callout: {
          tone: 'warning',
          title: 'Zero Software Installed on Legacy Boxes',
          body: 'karon-legacy-probe.sh uses only standard POSIX /bin/sh, ps, uname, rpm/dpkg/lslpp, and awk. It leaves zero files behind on the target server.',
        },
        codeBlocks: [
          {
            label: 'Agentless SSH sweep into karon-server',
            language: 'bash',
            code: `ssh -o BatchMode=yes readonly@sles10-legacy-01 \\
  'KARON_APP_NAME=legacy-erp KARON_ENV=prod KARON_TEAM=core-ops sh -s -- --dry-run' \\
  < scripts/karon-legacy-probe.sh \\
  | curl -fsSL -X POST \\
      -H "Authorization: Bearer \${KARON_API_KEY}" \\
      -H "Content-Type: application/json" \\
      --data-binary @- \\
      https://karon.internal:8080/api/v1/snapshots`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'systemctl status karon-agent shows active (running) under User=karon with MemoryCurrent < 25M.',
      'journalctl -u karon-agent -n 20 confirms snapshot submitted successfully with 0 errors.',
      'Verify passive TLS certificates from /etc/nginx or /etc/httpd appear in Compliance & Audit.',
    ],
    demoTab: 'legacy',
  },
  {
    slug: 'windows-iis',
    category: 'Deployment Playbooks',
    title: 'Windows Server, IIS & .NET / NuGet Discovery',
    shortTitle: 'Windows Server & IIS',
    subtitle:
      'Discover IIS Application Pools (w3wp.exe), physical site directories from applicationHost.config, .NET Framework 4.x vs .NET 6–9 versions, and NuGet SBOMs with a single static .exe.',
    readTime: '4 min',
    audiences: ['Windows Admins', '.NET Teams', 'AppSec'],
    sections: [
      {
        id: 'windows-dry-run',
        title: '1. Safe PowerShell Dry-Run (No Install Required)',
        summary:
          'Download the zero-CGO static Windows binary and run a local read-only dry-run to inspect IIS sites, AppPools, .NET targetFramework versions, and NuGet packages.',
        codeBlocks: [
          {
            label: 'PowerShell — Dry-run check',
            language: 'powershell',
            code: `Invoke-WebRequest \`
  -Uri "https://github.com/karon-sh/karon/releases/latest/download/karon-agent-windows-amd64.exe" \`
  -OutFile ".\\karon-agent.exe"

# Read-only inspection printed to stdout (sends nothing):
.\\karon-agent.exe --once --dry-run \`
  --app="store-pos-gateway" \`
  --env="prod" \`
  --team="retail-platform"`,
          },
        ],
      },
      {
        id: 'windows-installer',
        title: '2. Install 15-Minute Read-Only Scheduled Task',
        summary:
          'scripts/install-agent.ps1 places karon-agent.exe in C:\\Program Files\\Karon, writes C:\\ProgramData\\Karon\\agent.yaml, and registers a low-priority Scheduled Task (zero always-on service overhead).',
        callout: {
          tone: 'tip',
          title: 'How IIS & .NET Discovery Works Automatically',
          body: 'Karon parses %windir%\\System32\\inetsrv\\config\\applicationHost.config to map each w3wp.exe -ap "<AppPool>" to its exact physicalPath and bindings, reads web.config targetFramework (.NET Framework 4.5–4.8.1) or *.runtimeconfig.json (.NET Core / 5–9), and extracts pkg:nuget/... PURLs from *.deps.json, packages.config, and *.csproj.',
        },
        codeBlocks: [
          {
            label: 'PowerShell (Run as Administrator)',
            language: 'powershell',
            code: `$env:KARON_SERVER_URL = "https://karon.internal:8080"
$env:KARON_API_KEY    = "your-ingest-token"
$env:KARON_APP_NAME   = "store-pos-gateway-iis"
$env:KARON_ENV        = "prod"
$env:KARON_TEAM       = "store-systems"

irm https://karon.sh/install.ps1 | iex`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Run Get-ScheduledTask -TaskName KaronDiscoveryAgent | Start-ScheduledTask and confirm LastTaskResult = 0.',
      'Open Applications -> your IIS app in Karon to verify w3wp.exe physical folders, .NET EOL badges, and NuGet CVEs.',
      'Click Modernization Brief to get exact dotnet add package / .NET Framework 4.8.1 / .NET 8 upgrade steps.',
    ],
    demoTab: 'apps',
  },
  {
    slug: 'cloud-serverless',
    category: 'Deployment Playbooks',
    title: 'Multi-Cloud Serverless & Containers (AWS · GCP · Azure)',
    shortTitle: 'AWS · GCP · Azure Serverless',
    subtitle:
      'Audit AWS Lambda, Google Cloud Functions / Cloud Run, and Microsoft Azure Functions / App Service agentlessly using read-only cloud IAM — catching forgotten EOL runtimes like nodejs18.x, python3.8, and dotnet6.',
    readTime: '5 min',
    audiences: ['Cloud Engineers', 'FinOps / SecOps', 'Platform Eng'],
    table: {
      title: 'Built-In Agentless Cloud Collectors',
      headers: ['Cloud', 'Collector Flag', 'Minimum Read-Only Permission', 'What Karon Extracts'],
      rows: [
        ['AWS Lambda & PaaS', '--aws-lambda-only / --aws-paas', 'lambda:ListFunctions, rds:DescribeDBInstances, kafka:ListClusters, elasticache:DescribeCacheClusters, eks:ListClusters', 'Lambda runtimes & age + RDS/Aurora, MSK Kafka, ElastiCache & EKS versions, public exposure, plaintext MSK.'],
        ['Google Cloud & PaaS', '--gcp-only / --gcp-paas', 'roles/cloudfunctions.viewer, run.viewer, cloudsql.viewer, redis.viewer, container.viewer', 'Cloud Functions v2, Cloud Run, Cloud SQL (Postgres/MySQL), Memorystore Redis & GKE control-plane EOL.'],
        ['Microsoft Azure & PaaS', '--azure-only / --azure-paas', 'Reader (Web, PostgreSQL, Cache/redis, AKS)', 'Azure Functions, App Service, Managed PostgreSQL, Cache for Redis & AKS Kubernetes control-plane EOL.'],
      ],
    },
    sections: [
      {
        id: 'aws-lambda',
        title: '1. AWS Lambda (Zero-SDK SigV4 Collector + ECS Fargate Sidecar)',
        summary:
          'Poll multiple AWS regions from an EKS CronJob (deploy/cloud/aws-lambda-cronjob.yaml) using IRSA, or from any container with read-only IAM credentials.',
        codeBlocks: [
          {
            label: 'Poll AWS Lambda across regions',
            language: 'bash',
            code: `docker run --rm \\
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \\
  -e KARON_SERVER_URL="https://karon.internal:8080" \\
  -e KARON_API_KEY="your-ingest-token" \\
  -e KARON_AWS_LAMBDA_REGIONS="eu-west-2,us-east-1" \\
  -e KARON_AWS_LAMBDA_ONLY="true" \\
  ghcr.io/karon-sh/karon-agent:latest --once`,
          },
        ],
      },
      {
        id: 'gcp-serverless',
        title: '2. Google Cloud Functions & Cloud Run',
        summary:
          'Authenticates automatically via GKE Workload Identity / GCE metadata server, or via GCP_ACCESS_TOKEN in CI/local runs (see deploy/cloud/gcp-serverless-cronjob.yaml).',
        codeBlocks: [
          {
            label: 'Poll GCP Cloud Functions & Cloud Run',
            language: 'bash',
            code: `# Inside GKE/GCE (Workload Identity auto-detected):
karon-agent --gcp-only \\
  --gcp-project="my-gcp-prod" \\
  --gcp-region="europe-west2" \\
  --server="https://karon.internal:8080" --once

# Or from workstation / CI:
docker run --rm \\
  -e GCP_ACCESS_TOKEN="$(gcloud auth print-access-token)" \\
  -e KARON_SERVER_URL="https://karon.internal:8080" \\
  -e KARON_GCP_PROJECT="my-gcp-prod" \\
  -e KARON_GCP_REGIONS="europe-west2,us-central1" \\
  -e KARON_GCP_ONLY="true" \\
  ghcr.io/karon-sh/karon-agent:latest --once`,
          },
        ],
      },
      {
        id: 'azure-functions',
        title: '3. Microsoft Azure Functions & App Service',
        summary:
          'Uses AKS Managed Identity IMDS (169.254.169.254) automatically or AZURE_ACCESS_TOKEN (see deploy/cloud/azure-functions-cronjob.yaml).',
        codeBlocks: [
          {
            label: 'Poll Azure subscription Functions & App Services',
            language: 'bash',
            code: `docker run --rm \\
  -e AZURE_ACCESS_TOKEN="$(az account get-access-token --query accessToken -o tsv)" \\
  -e KARON_SERVER_URL="https://karon.internal:8080" \\
  -e KARON_AZURE_SUBSCRIPTION_ID="00001111-2222-3333-4444-555566667777" \\
  -e KARON_AZURE_ONLY="true" \\
  ghcr.io/karon-sh/karon-agent:latest --once`,
          },
        ],
      },
      {
        id: 'managed-cloud-paas',
        title: '4. Agentless Managed Cloud PaaS (RDS · MSK · Cloud SQL · Redis · EKS/GKE/AKS)',
        summary:
          'Discover managed data services and Kubernetes control-plane versions across AWS, GCP, and Azure with zero agents installed — feeding directly into Karon’s 30-product Backend EOL Radar and public-exposure checks.',
        codeBlocks: [
          {
            label: 'Poll AWS RDS/MSK/ElastiCache/EKS, GCP Cloud SQL/GKE & Azure Postgres/AKS',
            language: 'bash',
            code: `# 1. AWS Managed Data Services & EKS (SigV4 via IAM role / IRSA / IMDSv2):
karon-agent --cloud-paas-only --aws-paas="eu-west-2" \\
  --server="https://karon.internal:8080" --app="aws-prod-paas" --env="prod" --once

# 2. GCP Cloud SQL, Memorystore for Redis & GKE (Workload Identity / GCP_ACCESS_TOKEN):
karon-agent --cloud-paas-only --gcp-paas="my-gcp-prod" --gcp-region="europe-west2" \\
  --server="https://karon.internal:8080" --app="gcp-prod-paas" --env="prod" --once

# 3. Azure Managed PostgreSQL, Cache for Redis & AKS (Managed Identity / AZURE_ACCESS_TOKEN):
karon-agent --cloud-paas-only --azure-paas="00001111-2222-3333-4444-555566667777" \\
  --server="https://karon.internal:8080" --app="azure-prod-paas" --env="prod" --once`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Filter Hosts & OS by aws-lambda, aws-paas, gcp-serverless, gcp-paas, azure-functions, or azure-paas to confirm agentless inventory.',
      'Check Legacy & EOL Radar for deprecated serverless runtimes, outdated Postgres/Redis/Kafka engines, and nearing-EOL EKS/GKE/AKS clusters.',
    ],
    demoTab: 'hosts',
  },
  {
    slug: 'enterprise-mainframe',
    category: 'Enterprise & Legacy',
    title: 'VMware vCenter/ESXi, IBM AIX & IBM Z Mainframe / COBOL',
    shortTitle: 'VMware · AIX · Mainframe',
    subtitle:
      'Bring hypervisors, Power/AIX systems, Linux on IBM Z (s390x) compiled COBOL daemons, and classic IBM z/OS LPARs (CICS, Db2, IBM MQ) into the exact same glass as Kubernetes.',
    readTime: '6 min',
    audiences: ['Mainframe Systems Prog', 'Virtualization Ops', 'Enterprise Architects'],
    sections: [
      {
        id: 'vmware-vcenter',
        title: '1. VMware vCenter & ESXi 6.0–8.0 (100% Agentless)',
        summary:
          'Never install third-party agents onto ESXi hypervisors. Run karon-agent --vcenter-only from a central collector box with a read-only vSphere account to inventory every ESXi host, build version, cluster, and EOL status.',
        codeBlocks: [
          {
            label: 'Agentless vSphere REST API poll',
            language: 'bash',
            code: `karon-agent --vcenter-only \\
  --vcenter-url="https://vcenter-dc1.corp.internal" \\
  --vcenter-user="karon-ro@vsphere.local" \\
  --vcenter-password="\${VCENTER_PASS}" \\
  --vcenter-insecure \\
  --server="https://karon.internal:8080" --once`,
          },
        ],
      },
      {
        id: 'ibm-aix',
        title: '2. IBM AIX 7.2 / 7.3 (Native ppc64 Binary)',
        summary:
          'Cross-compiled static AIX binary (karon-agent-aix-ppc64) collects exact Technology Level / Service Pack via oslevel -s and builds a full native CycloneDX SBOM from lslpp -Lc.',
        codeBlocks: [
          {
            label: 'Run static AIX ppc64 agent',
            language: 'bash',
            code: `curl -fsSL -o /usr/local/bin/karon-agent \\
  https://github.com/karon-sh/karon/releases/latest/download/karon-agent-aix-ppc64
chmod +x /usr/local/bin/karon-agent

/usr/local/bin/karon-agent --once \\
  --server="https://karon.internal:8080" \\
  --app="erp-order-aix" --env="prod" --team="core-erp"`,
          },
        ],
      },
      {
        id: 'ibm-z-cobol',
        title: '3. Linux on IBM Z (s390x) & Compiled COBOL Discovery',
        summary:
          'The static karon-agent-linux-s390x binary reads /proc/sysinfo (LPAR, CEC model, z/VM hypervisor) and inspects running ELF binaries (DT_NEEDED + /proc/<pid>/maps) to detect compiled GnuCOBOL (libcob.so), Micro Focus / Rocket Visual COBOL, and IBM COBOL for Linux with zero CGO.',
        codeBlocks: [
          {
            label: 'Linux on IBM Z (s390x) static binary',
            language: 'bash',
            code: `curl -fsSL -o /usr/local/bin/karon-agent \\
  https://github.com/karon-sh/karon/releases/latest/download/karon-agent-linux-s390x
chmod +x /usr/local/bin/karon-agent

/usr/local/bin/karon-agent --once \\
  --server="https://karon.internal:8080" \\
  --app="zlinux-ledger-cobol" --env="prod"`,
          },
        ],
      },
      {
        id: 'ibm-zos',
        title: '4. Classic IBM z/OS (CICS, COBOL, Db2, MQ) via z/OSMF / Zowe',
        summary:
          'Poll IBM z/OS LPARs completely agentlessly over HTTPS via z/OSMF REST APIs or Zowe API Mediation Layer — discovering z/OS release level, CICS regions, Db2 subsystems, IBM MQ queue managers, and WebSphere Liberty on USS.',
        codeBlocks: [
          {
            label: 'Agentless z/OSMF collector (or test locally with make mainframe-lab)',
            language: 'bash',
            code: `karon-agent --zosmf-only \\
  --zosmf-url="https://zosmf.corp.internal:10443" \\
  --zosmf-user="KARONRO" \\
  --zosmf-password="\${ZOSMF_PASS}" \\
  --server="https://karon.internal:8080" \\
  --app="core-ledger-cics" --env="prod" --once`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Check Hosts & OS for vmware-esxi, aix, ibm-z, and ibm-zos platform badges with accurate EOL dates.',
      'Run make mainframe-lab locally on macOS/Linux to watch a genuine QEMU s390x compiled COBOL binary auto-register.',
    ],
    demoTab: 'map',
  },
  {
    slug: 'integrations-renovate-ai-mcp',
    category: 'Integrations & Automation',
    title: 'Mend Renovate, Claude Code, GitHub Copilot & Karon MCP Server',
    shortTitle: 'Renovate, Claude & Copilot (MCP)',
    subtitle:
      'Turn live production discoveries directly into prioritized PRs and IDE-grounded fixes — with an Org-Wide Mend Renovate preset, per-app AI Fix Kits, a built-in read-only MCP server (HTTP + stdio), and Pre-Deploy CI Image Policy Gates.',
    readTime: '6 min',
    audiences: ['Developers', 'Platform Eng', 'AppSec', 'DevEx'],
    table: {
      title: 'How Karon Connects Production Reality to Coding Automation',
      headers: ['Tool', 'Endpoint / Flag', 'What It Solves'],
      rows: [
        [
          'Mend Renovate (Org Preset)',
          'GET /api/v1/renovate-preset.json',
          'Single org-wide URL every repo extends. Pins live P0 CISA KEVs at prPriority: 100, blocks silent AGPL/BSL bumps, skips OpenVEX waivers, and batches weekly noise.',
        ],
        [
          'Mend Renovate (Per-App)',
          'GET /api/v1/apps/{id}/renovate',
          'App-scoped renovate.json tuned to exact served directories, lockfiles, and EOL base images running for that service.',
        ],
        [
          'Karon MCP Server (HTTP)',
          'POST /api/v1/mcp',
          'Standard JSON-RPC 2.0 MCP endpoint exposing 7 read-only tools + 3 resources directly to Claude Code, GitHub Copilot (VS Code), and Cursor — RBAC-scoped with zero secrets or IPs.',
        ],
        [
          'Karon MCP Server (Stdio)',
          'karon-server --mcp-stdio',
          'Air-gapped local stdio MCP server reading directly from SQLite or PostgreSQL without opening an HTTP port.',
        ],
        [
          'Pre-Deploy CI Image Gate',
          'karon-agent --scan-image=...',
          'Scans candidate Docker images or local dirs in GitHub Actions / GitLab CI against live Karon policies (exits code 2 on violation without polluting prod inventory).',
        ],
      ],
    },
    sections: [
      {
        id: 'org-renovate-preset',
        title: '1. Roll Out Karon’s Shared Org-Wide Mend Renovate Preset',
        summary:
          'Instead of maintaining custom Renovate rules in hundreds of repositories, point every service’s renovate.json at Karon’s live fleet preset. Whenever a new CISA KEV or AGPL license lands in production, Renovate automatically reprioritizes PRs on its next run.',
        callout: {
          tone: 'tip',
          title: 'Zero PR Fatigue + Legal Safety',
          body: 'Karon automatically sets enabled: false on AGPL/BSL/SSPL packages (preventing silent copyleft upgrades while suggesting permissive replacements like Apache PDFBox) and drops CVEs already triaged via OpenVEX not_affected/risk_accepted.',
        },
        codeBlocks: [
          {
            label: 'renovate.json (drop into any GitHub / GitLab repo)',
            language: 'json',
            code: `{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "https://karon.internal:8080/api/v1/renovate-preset.json"
  ]
}`,
          },
          {
            label: 'Team-scoped preset or per-app download via CLI',
            language: 'bash',
            code: `# Inspect org-wide or team-specific Mend Renovate preset:
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/renovate-preset.json?team=supply-chain" -o renovate.json

# Or pull a single application's tailored renovate.json:
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/renovate?download=1" -o renovate.json`,
          },
        ],
      },
      {
        id: 'mcp-claude-copilot',
        title: '2. Connect Claude Code & GitHub Copilot to Karon’s Read-Only MCP Server',
        summary:
          'Karon ships a zero-dependency, read-only Model Context Protocol (MCP) server exposing 7 live tools (karon_overview, karon_search_blast_radius, karon_get_app_context, karon_get_fix_kit, karon_get_attack_paths, karon_list_policy_violations, karon_get_team_scorecards) and 3 JSON resources.',
        callout: {
          tone: 'security',
          title: 'Prompt-Safe & RBAC-Enforced',
          body: 'MCP responses strip host IP addresses, raw process command lines, and credentials, and enforce the caller’s Google SSO / RBAC team scope + log every tool invocation to Karon’s SHA-256 SIEM audit stream.',
        },
        codeBlocks: [
          {
            label: 'Claude Code CLI — Add Karon HTTP MCP Server',
            language: 'bash',
            code: `claude mcp add --transport http karon https://karon.internal:8080/api/v1/mcp \\
  --header "Authorization: Bearer \${KARON_READ_API_KEY}"

# Example prompt inside Claude Code:
# "Use karon_get_fix_kit for warehouse-erp-legacy::prod, upgrade the vulnerable Maven artifacts,
#  replace AGPL itextpdf with Apache PDFBox, and run mvn test."`,
          },
          {
            label: '.vscode/mcp.json — GitHub Copilot Agent Mode (VS Code)',
            language: 'json',
            code: `{
  "inputs": [
    {
      "id": "karon_read_token",
      "type": "promptString",
      "description": "Karon Read API Bearer Token",
      "password": true
    }
  ],
  "servers": {
    "karon-runtime-atlas": {
      "type": "http",
      "url": "https://karon.internal:8080/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer \${input:karon_read_token}"
      }
    }
  }
}`,
          },
          {
            label: 'Local / Air-Gapped Stdio MCP Server (karon-server --mcp-stdio)',
            language: 'json',
            code: `{
  "mcpServers": {
    "karon": {
      "command": "/usr/local/bin/karon-server",
      "args": ["--mcp-stdio", "--db=/var/lib/karon/karon.db"]
    }
  }
}`,
          },
        ],
      },
      {
        id: 'ci-policy-gate',
        title: '3. Enforce Karon Pre-Deploy Policy Gate in GitHub Actions / GitLab CI',
        summary:
          'Verify AI-assisted or Renovate PRs before they ever reach production. karon-agent --scan-image evaluates a container image or build folder against your central Karon Runtime Policies and exits code 2 if any HIGH/CRITICAL violation remains.',
        codeBlocks: [
          {
            label: '.github/workflows/karon-policy-gate.yml (Reusable Karon GitHub Action)',
            language: 'yaml',
            code: `name: Karon Pre-Deploy Policy Gate
on: [pull_request]
jobs:
  runtime-policy-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: karon-sh/karon/.github/actions/policy-gate@v1.2.0
        with:
          target: "dir:."
          server-url: \${{ vars.KARON_SERVER_URL }}
          api-key: \${{ secrets.KARON_API_KEY }}
          app-name: \${{ github.event.repository.name }}
          environment: prod
          fail-on: high`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Confirm GET /api/v1/renovate-preset.json returns valid JSON with $schema and >= version pins.',
      'Open Integrations → Read-Only MCP Server and click Test Live tools/list to verify all 7 tools respond.',
      'Run karon-agent --scan-image="dir:." --dry-run locally on any repo to inspect the candidate snapshot.',
    ],
    demoTab: 'integrations',
  },
  {
    slug: 'integrations-slack-servicenow',
    category: 'Integrations & Automation',
    title: 'Integrating Slack Webhooks & ServiceNow (CMDB + Incidents)',
    shortTitle: 'Slack & ServiceNow',
    subtitle:
      'Wire Karon into your live incident and ITIL workflows: deduplicated real-time Slack/generic JSON CISA KEV webhook alerts, scheduled Monday Slack Block Kit executive scorecards, and live idempotent ServiceNow cmdb_ci_appl + P0 Security Incident sync.',
    readTime: '5 min',
    audiences: ['SRE', 'ITSM / ServiceNow Admins', 'Security Ops', 'Engineering Leadership'],
    table: {
      title: 'Operational Messaging & ITSM Touchpoints',
      headers: ['Integration', 'Trigger / Schedule', 'Endpoints & Env Vars'],
      rows: [
        [
          'Slack / Webhook Real-Time Alerts',
          'On every new CRITICAL or CISA KEV match (deduplicated; retries on delivery failure)',
          'KARON_WEBHOOK_URL (JSON webhook payload with Slack-compatible text + structured attachments)',
        ],
        [
          'Slack Weekly Executive Digest',
          'Recurring (--digest-interval=168h) or Admin manual POST',
          'GET/POST /api/v1/integrations/slack/digest + KARON_WEBHOOK_URL (Block Kit payload)',
        ],
        [
          'ServiceNow CMDB (cmdb_ci_appl)',
          'Dry-run preview (zero creds) or idempotent Table API push (GET correlation_id -> PATCH/POST)',
          'GET /api/v1/integrations/servicenow/preview & POST /sync + KARON_SERVICENOW_*',
        ],
        [
          'ServiceNow P0 Incidents',
          'Auto-models KEVs, expired TLS certs & critical posture',
          'Maps impact=1, urgency=1, assignment_group=<team>, correlation_id & remediation notes',
        ],
      ],
    },
    sections: [
      {
        id: 'slack-setup',
        title: '1. Slack Real-Time Alerts & Weekly CTO Block Kit Digests',
        summary:
          'Create an Incoming Webhook in your Slack App (bound to #sec-alerts or #platform-hygiene) and pass it via KARON_WEBHOOK_URL. Karon automatically sends deduplicated real-time JSON alerts when a new CISA KEV or CRITICAL CVE hits production AND delivers a formatted weekly Slack Block Kit scorecard when KARON_DIGEST_INTERVAL is set.',
        callout: {
          tone: 'security',
          title: 'SSRF-Hardened Outbound Webhooks & Role Separation',
          body: 'Karon validates http/https schemes, blocks cloud IMDS/link-local targets (169.254.0.0/16, fe80::/10), disables cross-origin secret-leaking redirects, enforces strict 10-second outbound timeouts, and requires Admin RBAC for mutating POST triggers (read-only KARON_READ_API_KEY can preview GET endpoints only).',
        },
        codeBlocks: [
          {
            label: 'Enable Slack real-time alerts + weekly Monday digest on karon-server',
            language: 'bash',
            code: `export KARON_WEBHOOK_URL="https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"
export KARON_DIGEST_INTERVAL="168h"   # Every 7 days (or trigger anytime via Admin UI / SSO session)

./bin/karon-server --addr=:8080 --db="$KARON_DB" --web-dir=web/dist

# Preview Slack Block Kit digest (read-only token allowed):
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '.summary_text'

# Trigger immediate delivery (requires Admin SSO session or open demo mode; read-only tokens receive HTTP 403):
curl -fsS -X POST -b karon-admin-cookie.jar \\
  -H "Origin: https://karon.internal:8080" \\
  "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '{sent, delivery_note}'`,
          },
          {
            label: 'Kubernetes Helm values snippet (Slack secret)',
            language: 'bash',
            code: `kubectl -n karon-system create secret generic karon-integrations \\
  --from-literal=webhook-url="https://hooks.slack.com/services/..."

# Pass KARON_WEBHOOK_URL and KARON_DIGEST_INTERVAL=168h via Deployment envFrom/env`,
          },
        ],
      },
      {
        id: 'servicenow-setup',
        title: '2. ServiceNow CMDB (cmdb_ci_appl) & Security Incident Sync',
        summary:
          'Keep your enterprise CMDB automatically aligned with what is genuinely running in production — including exact runtime versions, EOL status, and Git repo provenance — while raising structured P0 incidents for actively exploited KEVs, expired TLS certs, and exposed debug ports.',
        bullets: [
          'Create a dedicated least-privilege ServiceNow service account (e.g. svc_karon_sync) with Web Service Access Only enabled.',
          'Grant read/write access exclusively to /api/now/table/cmdb_ci_appl and /api/now/table/incident so Karon can look up existing correlation_id records and PATCH in place without duplicates.',
          'Always test with GET /api/v1/integrations/servicenow/preview first — works with zero credentials so CAB / ITSM leads can review every exact field before enabling live writes.',
        ],
        codeBlocks: [
          {
            label: 'Configure live ServiceNow Table API credentials & run sync',
            language: 'bash',
            code: `export KARON_SERVICENOW_INSTANCE="https://your-org.service-now.com"
export KARON_SERVICENOW_USER="svc_karon_sync"
export KARON_SERVICENOW_PASSWORD="\${SNOW_SERVICE_PASSWORD}"

# 1. Inspect exact CMDB CIs and Incident tickets before writing (zero mutation, read-only key allowed):
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/integrations/servicenow/preview" | \\
  jq '{live_connected, cmdb_count: (.cmdb_records|length), incident_count: (.incidents|length)}'

# 2. Push idempotent CMDB updates & P0 Security Incidents to ServiceNow (Admin role required):
curl -fsS -X POST -b karon-admin-cookie.jar \\
  -H "Origin: https://karon.internal:8080" \\
  "https://karon.internal:8080/api/v1/integrations/servicenow/sync" | jq '{synced_count, sync_note}'`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Open Integrations in the Karon Console and inspect both the Slack Block Kit JSON and ServiceNow Incident/CMDB tabs.',
      'Click Test / Send Digest to confirm delivery into your Slack test channel and verify the event appears in /api/v1/audit.',
      'Confirm ServiceNow preview lists accurate assignment_group (team) mappings before setting KARON_SERVICENOW_* credentials.',
    ],
    demoTab: 'integrations',
  },
  {
    slug: 'integrations-dx-backstage-siem',
    category: 'Integrations & Automation',
    title: 'Integrating DX (getdx.com), Backstage, Prometheus & SIEM (Splunk / Datadog)',
    shortTitle: 'DX, Backstage, Metrics & SIEM',
    subtitle:
      'Feed live production hygiene grades into DX (getdx.com) scorecards, auto-generate Backstage catalog-info.yaml entities, scrape 20+ Prometheus gauges into Grafana, and stream tamper-evident SHA-256 JSONL audit logs into Splunk, Datadog, or Sentinel.',
    readTime: '6 min',
    audiences: ['DevEx / Platform Eng', 'SRE / Observability', 'SOC / SIEM Engineers'],
    table: {
      title: 'Engineering Intelligence, Observability & SIEM Feeds',
      headers: ['Platform', 'Karon Endpoint / Format', 'Key Signals Exported'],
      rows: [
        [
          'DX (getdx.com)',
          'POST /api/v1/integrations/dx/sync (KARON_DX_API_TOKEN) + GET /api/v1/scorecards',
          'Native server-side DX entity upsert + preview: owner_team, hygiene score (0-100), grade (A-F), EOL count, KEV count, provenance coverage %.',
        ],
        [
          'Spotify Backstage',
          'GET /api/v1/apps/{id}/backstage (catalog-info.yaml)',
          'Standard backstage.io/v1alpha1 Component with owner, lifecycle, karon.io/* annotations, and Git provenance links.',
        ],
        [
          'Prometheus / Grafana',
          'GET /metrics (OpenMetrics / Prometheus text)',
          '20+ live gauges: karon_org_hygiene_score, karon_kev_vulnerabilities_total, karon_attack_paths_total, karon_tls_certs_expired_total, karon_high_risk_licenses_total.',
        ],
        [
          'Splunk / Datadog / Elastic',
          'GET /api/v1/audit?format=jsonl OR --audit-log=<file>',
          'SHA-256 hash-chained JSONL SIEM events for snapshot ingests (with mTLS CN), VEX decisions, MCP tool calls, CI gates & auth denials.',
        ],
      ],
    },
    sections: [
      {
        id: 'dx-integration',
        title: '1. Sync Live Runtime Scorecards & Service Catalog into DX (getdx.com)',
        summary:
          'DX (getdx.com) combines developer experience surveys with real software catalog and scorecard signals. Set KARON_DX_API_TOKEN (and optionally KARON_DX_API_URL) on karon-server to push entities natively via POST /api/v1/integrations/dx/sync, or inspect the offline dx_catalog_preview inside GET /api/v1/scorecards.',
        codeBlocks: [
          {
            label: 'Native server-side DX sync (or manual preview via /api/v1/scorecards)',
            language: 'bash',
            code: `# 1. Configure native DX sync on karon-server:
export KARON_DX_API_TOKEN="\${DX_WEB_API_TOKEN}"
export KARON_DX_API_URL="https://api.getdx.com/entities.upsert"

# 2. Trigger live DX push from the Integrations tab (Admin) or inspect offline preview:
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/scorecards" | jq '{org_score, org_grade, sample_entity: .dx_catalog_preview[0]}'`,
          },
        ],
      },
      {
        id: 'backstage-integration',
        title: '2. Auto-Register Discovered Services in Backstage',
        summary:
          'Eliminate stale catalog-info.yaml files for legacy monoliths and forgotten VMs. Export valid Backstage Component descriptors directly from Karon’s live runtime inventory.',
        codeBlocks: [
          {
            label: 'Download Backstage catalog-info.yaml for any live service',
            language: 'bash',
            code: `curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/apps/order-fulfilment-api::prod/backstage" -o catalog-info.yaml

cat catalog-info.yaml`,
          },
        ],
      },
      {
        id: 'prometheus-grafana',
        title: '3. Prometheus Scrape & Alertmanager Rules (Grafana Ready)',
        summary:
          'Point Prometheus at /metrics (authenticated with your Read API token) to graph 30-day hygiene burn-down and page SRE/AppSec on new KEVs, expired TLS certs, or new Tier-1 attack paths.',
        codeBlocks: [
          {
            label: 'prometheus.yml scrape config + alert rules',
            language: 'yaml',
            code: `# prometheus.yml
scrape_configs:
  - job_name: karon
    scrape_interval: 60s
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/secrets/karon_read_api_key
    static_configs:
      - targets: ['karon-server.karon-system.svc:8080']

# karon-alerts.yml
groups:
  - name: karon-runtime-security
    rules:
      - alert: KaronActiveCISAKEV
        expr: karon_kev_vulnerabilities_total > 0
        for: 5m
        labels: { severity: critical }
        annotations:
          summary: "{{ $value }} CISA KEV vulnerability(ies) running in production"
      - alert: KaronExpiredTLSCert
        expr: karon_tls_certs_expired_total > 0
        for: 5m
        labels: { severity: critical }
        annotations:
          summary: "{{ $value }} live TLS certificate(s) expired in production"
      - alert: KaronTier1AttackPath
        expr: karon_attack_paths_total > 0
        for: 15m
        labels: { severity: high }
        annotations:
          summary: "{{ $value }} blast-radius attack path(s) to Tier-1 services detected"`,
          },
        ],
      },
      {
        id: 'siem-audit-stream',
        title: '4. Stream Hash-Chained JSONL Audit Logs to Splunk / Datadog / Elastic',
        summary:
          'Pass --audit-log=/var/log/karon/audit.jsonl on karon-server to write append-only, SHA-256 hash-chained JSONL lines for Fluent Bit, Datadog Agent, or Splunk Universal Forwarder — or pull directly via GET /api/v1/audit?format=jsonl.',
        codeBlocks: [
          {
            label: 'Enable file sink + Fluent Bit / Splunk / Datadog ingestion',
            language: 'bash',
            code: `# 1. Run karon-server with immutable JSONL SIEM audit file:
./bin/karon-server --addr=:8443 --db="$KARON_DB" \\
  --audit-log="/var/log/karon/audit.jsonl" \\
  --tls-cert=/etc/karon/tls/server.crt --tls-key=/etc/karon/tls/server.key \\
  --tls-client-ca=/etc/karon/tls/agent-ca.pem --mtls-require-agent

# 2. Or pull NDJSON directly from API (requires admin or security_auditor RBAC role):
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8443/api/v1/audit?format=jsonl&limit=500"`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Confirm GET /api/v1/scorecards includes dx_catalog_preview entities matching your engineering teams.',
      'Confirm Prometheus scrapes karon_org_hygiene_score and karon_attack_paths_total cleanly from /metrics.',
      'Confirm GET /api/v1/audit returns chain_verified: true and /api/v1/audit?format=jsonl streams valid NDJSON.',
    ],
    demoTab: 'scorecards',
  },
  {
    slug: 'production-ops',
    category: 'Operations & Security',
    title: 'Production Hardening, mTLS, PostgreSQL, Google SSO, Benchmarks & APIs',
    shortTitle: 'Hardening, mTLS, SSO & APIs',
    subtitle:
      'Everything required to pass enterprise InfoSec review: PostgreSQL HA, Mutual TLS (mTLS) client-cert agent auth, Google Workspace OIDC SSO + YAML RBAC, SHA-256 SIEM audit logging, verified fleet benchmarks, and fuzz-tested parsers.',
    readTime: '7 min',
    audiences: ['InfoSec', 'Platform Architects', 'Compliance / Audit', 'SRE'],
    table: {
      title: 'Key karon-server Environment Variables & Hardening Flags',
      headers: ['Environment Variable', 'Default', 'Purpose'],
      rows: [
        ['KARON_DB', 'karon.db', 'SQLite file path OR PostgreSQL DSN (postgres://user:pass@host:5432/karon?sslmode=require).'],
        ['KARON_API_KEY / KARON_READ_API_KEY', '(none)', 'Constant-time Bearer auth: KARON_API_KEY protects ingest/CI gate; KARON_READ_API_KEY grants read-only security_auditor access to read APIs, /metrics, /api/v1/mcp & /audit.'],
        ['KARON_TLS_CERT / KARON_TLS_KEY', '(HTTP)', 'Enables native TLS 1.2+/1.3 HTTPS serving with HSTS, CSP & Permissions-Policy headers.'],
        ['KARON_TLS_CLIENT_CA / KARON_MTLS_REQUIRE_AGENT', '(off)', 'Verifies X.509 client certificates on agent ingest & CI gate endpoints and audits client CN.'],
        ['KARON_AUDIT_LOG', '(in-memory)', 'Append-only SHA-256 hash-chained JSONL SIEM audit file (0600) + GET /api/v1/audit?format=jsonl.'],
        ['KARON_OIDC_ISSUER / CLIENT_ID / SECRET', '(demo mode)', 'Provider-agnostic OpenID Connect SSO (Entra ID, Okta, Keycloak, Auth0, Google). Legacy KARON_GOOGLE_* flags also supported.'],
        ['KARON_OIDC_ALLOWED_DOMAINS', '(any)', 'Comma-separated corporate email domain allow-list (e.g. example.org).'],
        ['KARON_WEBHOOK_URL / KARON_DIGEST_INTERVAL / KARON_ALERT_COOLDOWN', '(none / 6h)', 'Real-time KEV, Shadow IT, TLS (<=14d) & mTLS (<=30d) drift alerts with deduplication cooldowns + weekly Block Kit digests.'],
        ['KARON_TEAMS_WEBHOOK_URL / KARON_JIRA_* / KARON_PAGERDUTY_ROUTING_KEY', '(preview)', 'Microsoft Teams Adaptive Cards 1.4, idempotent Jira remediation epics (with AI fix prompts), and PagerDuty Events API v2 KEV escalation.'],
        ['KARON_SERVICENOW_INSTANCE / USER / PASSWORD / _SYNC_INTERVAL', '(preview)', 'Bidirectional ServiceNow CMDB ownership pull, idempotent cmdb_ci_appl & incident sync, and cleared-CVE auto-close (HA advisory-locked).'],
        ['KARON_DX_API_TOKEN / KARON_DX_API_URL / _SYNC_INTERVAL', '(preview)', 'Native DX (getdx.com) catalog push via POST /api/v1/integrations/dx/sync or scheduled HA-locked --dx-sync-interval.'],
        ['KARON_EOL_SYNC_INTERVAL', '(offline)', 'Optional periodic live refresh of Karon’s 30+ backend & runtime EOL lifecycles from endoflife.date (e.g. 24h) with offline fallback.'],
        ['KARON_ENROLL_CA_CERT / KARON_ENROLL_CA_KEY', '(off)', 'Enables 1-click short-lived bootstrap enrollment tokens (POST /api/v1/enrollment/tokens) & zero-restart agent mTLS cert rotation.'],
        ['KARON_HUB_URL / KARON_HUB_ENCLAVE_ID / KARON_HUB_SIGNING_SECRET', '(off)', 'Multi-enclave hub-and-spoke federation shipping HMAC-SHA256-signed gzipped delta rollups from PCI/air-gapped enclaves.'],
        ['KARON_SCIM_TOKEN / KARON_ENABLE_POSTGRES_RLS', '(off)', 'RFC 7643/7644 SCIM 2.0 dynamic group-to-RBAC sync (/scim/v2/Users, /Groups) and multi-tenant PostgreSQL 16 Row-Level Security.'],
        ['KARON_OTLP_ENDPOINT / KARON_OTLP_INTERVAL', '(off)', 'OpenTelemetry OTLP/HTTP metrics push (Datadog, Dynatrace, New Relic, Grafana Cloud).'],
        ['KARON_POLICY_FILE', '(built-in)', 'Optional YAML file overriding Karon’s 8 built-in runtime governance policy rules (/api/v1/policies/evaluate).'],
        ['KARON_RBAC_FILE', '(open/admin)', 'Optional YAML file mapping Google SSO users/domains to admin, security_auditor, or team_member roles.'],
        ['KARON_LLM_PROVIDER / KEY / ENDPOINT', '(offline)', 'Optional gemini, openai, or air-gapped ollama LLM for executive modernization narratives.'],
        ['KARON_POD_TTL / KARON_HOST_TTL', '2h / 72h', 'Automatic janitor pruning stale pods, hosts, orphaned service edges, findings, and expired snapshots.'],
      ],
    },
    sections: [
      {
        id: 'mtls-agent-auth',
        title: '1. Zero-Trust Mutual TLS (mTLS) Agent Authentication',
        summary:
          'Eliminate static shared API keys on bare-metal and VM fleets by authenticating every karon-agent with an X.509 client certificate signed by your internal corporate PKI. Browsers and /healthz probes still connect cleanly over HTTPS while agent ingestion strictly enforces verified client certs.',
        codeBlocks: [
          {
            label: 'Server-side mTLS + agent-side client certificate setup',
            language: 'bash',
            code: `# 1. Start karon-server with TLS + mandatory agent mTLS + SHA-256 SIEM audit log:
./bin/karon-server --addr=:8443 --db="$KARON_DB" --web-dir=web/dist \\
  --tls-cert=/etc/karon/tls/server.crt \\
  --tls-key=/etc/karon/tls/server.key \\
  --tls-client-ca=/etc/karon/tls/corporate-agent-ca.pem \\
  --mtls-require-agent \\
  --audit-log=/var/log/karon/audit.jsonl

# 2. Configure karon-agent on VMs / bare metal with client keypair (or via /etc/karon/agent.yaml tls: block):
KARON_CA_CERT=/etc/karon/tls/corporate-root-ca.pem \\
KARON_CLIENT_CERT=/etc/karon/tls/agent-host01.crt \\
KARON_CLIENT_KEY=/etc/karon/tls/agent-host01.key \\
karon-agent --server=https://karon.internal:8443 --app=core-erp --env=prod`,
          },
        ],
      },
      {
        id: 'postgres-ha',
        title: '2. PostgreSQL HA Stack & Measured Fleet Capacity',
        summary:
          'Switch from embedded SQLite to PostgreSQL 15/16 simply by passing a postgres:// DSN in KARON_DB. All schema migrations, SHA-256 SBOM deduplication, throttled daily metrics rollups, and compliance SQL queries run natively via pure-Go pgx/v5.',
        callout: {
          tone: 'tip',
          title: 'Verified Benchmark Capacity & Fuzz-Tested Parsers',
          body: 'Measured on Apple Silicon (go test -bench=. ./internal/server): ~1,004 parallel snapshots/sec (0.99 ms/op) on a single zero-CGO SQLite node (comfortably sustaining 30,000+ hosts at 5-min intervals), 4.7 ms overview query on a 100-host/3,000-component fleet, and 0.60 ms org Renovate preset generation. All 5 SBOM/ELF/redaction parsers pass native Go fuzz testing (make fuzz) with zero panics.',
        },
        codeBlocks: [
          {
            label: 'Run Karon + PostgreSQL 16 locally & verify benchmarks / fuzzers',
            language: 'bash',
            code: `docker compose -f deploy/docker-compose.postgres.yml up --build

# Run native Go parser fuzzers & fleet load benchmarks locally:
make fuzz
make bench`,
          },
        ],
      },
      {
        id: 'google-sso',
        title: '3. Enable Enterprise OIDC SSO (Google, Entra ID, Okta, Keycloak) & YAML RBAC',
        summary:
          'Point KARON_OIDC_ISSUER at any standard OpenID Connect provider (Google Workspace, Microsoft Entra ID, Okta, Keycloak, Auth0) with callback https://<your-karon-host>/auth/oidc/callback. Sessions use HMAC-SHA256 HttpOnly cookies with Origin/Sec-Fetch-Site CSRF defense-in-depth, and KARON_RBAC_FILE scopes engineers strictly to their own teams across every REST, VEX, Renovate, and MCP endpoint.',
        callout: {
          tone: 'tip',
          title: 'Demo Mode Stays Instant',
          body: 'Whenever OIDC client credentials are unset, Karon stays in zero-login Demo / Open Read mode automatically — ideal for public sandboxes and local dev labs.',
        },
        codeBlocks: [
          {
            label: 'Enterprise OIDC SSO (Entra ID / Okta / Google) + RBAC + OTLP on karon-server',
            language: 'bash',
            code: `# Works with Microsoft Entra ID, Okta, Keycloak, Auth0, or Google Workspace:
export KARON_OIDC_ISSUER="https://login.microsoftonline.com/<TENANT_ID>/v2.0"
export KARON_OIDC_CLIENT_ID="YOUR_CLIENT_ID"
export KARON_OIDC_CLIENT_SECRET="YOUR_CLIENT_SECRET"
export KARON_OIDC_REDIRECT_URL="https://karon.example.org/auth/oidc/callback"
export KARON_OIDC_ALLOWED_DOMAINS="example.org"
export KARON_SESSION_SECRET="$(openssl rand -hex 32)"
export KARON_RBAC_FILE="/etc/karon/rbac.yaml"
export KARON_OTLP_ENDPOINT="https://otel.internal:4318/v1/metrics"

./bin/karon-server --addr=:8443 --db="$KARON_DB" --web-dir=web/dist`,
          },
        ],
      },
      {
        id: 'prometheus-compliance',
        title: '4. Complete REST, Compliance, Renovate, MCP & Audit API Reference',
        summary:
          'Automate DORA, PCI-DSS 4.0, ISO 27001:2022, NIS2 evidence packs, zero-day blast radius briefs, Org Renovate presets, MCP tool queries, and SIEM audit pulls directly from CI or GRC pipelines.',
        codeBlocks: [
          {
            label: 'Core Production REST & Automation Recipes',
            language: 'bash',
            code: `# 1. Prometheus metrics & SHA-256 tamper-evident EU DORA / PCI-DSS 4.0 compliance audit packs:
curl -fsS https://karon.internal:8080/metrics | grep '^karon_'
curl -fsS "https://karon.internal:8080/api/v1/compliance?framework=dora" | jq '{score_percent, sha256_digest}'

# 2. Highest-priority exploitable CVEs (CISA KEV + EPSS >= 10%) & Zero-Day Incident Brief:
curl -fsS "https://karon.internal:8080/api/v1/vulnerabilities?severity=EXPLOITABLE" | jq '.[].id'
curl -fsS "https://karon.internal:8080/api/v1/search?q=CVE-2021-44228" | jq -r '.incident_brief_markdown'

# 3. Runtime Policy-as-Code gate (fleet or pre-deploy CI candidate image):
curl -fsS "https://karon.internal:8080/api/v1/policies/evaluate?fail_on=high" | jq -e '.overall_status == "PASS"'
karon-agent --scan-image="ghcr.io/your-org/app:v1.2" --server="https://karon.internal:8080" --policy-fail-on=high

# 4. Org-wide & per-app Mend Renovate presets + Claude Code / GitHub Copilot prompts:
curl -fsS "https://karon.internal:8080/api/v1/renovate-preset.json" -o renovate-preset.json
curl -fsS "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/ai-prompts" | jq -r '.claude_code_prompt'

# 5. Live MCP JSON-RPC query & SHA-256 hash-chained SIEM audit stream:
curl -fsS -X POST -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "https://karon.internal:8080/api/v1/mcp" | jq '.result.tools[].name'
curl -fsS "https://karon.internal:8080/api/v1/audit?format=jsonl&limit=100"

# 6. OpenVEX v0.2.0 export, Boardroom PDF/HTML Briefing, SBOM Drift Diff & Top-3 Fixes Simulator:
curl -fsS "https://karon.internal:8080/api/v1/vex?format=openvex" -o karon-openvex.json
curl -fsS "https://karon.internal:8080/api/v1/briefing?format=html" -o karon-boardroom-briefing.html
curl -fsS "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/sbom-diff" | jq '{added_count, removed_count, upgraded_count}'
curl -fsS "https://karon.internal:8080/api/v1/remediation/impact?limit=3" | jq '{headline: .summary.headline, top: [.top_fixes[] | {pkg: .package_name, fix: .recommended_version, kevs: .kev_eliminated}]}'
curl -fsS -X POST "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '{sent, delivery_note}'
curl -fsS "https://karon.internal:8080/api/v1/integrations/servicenow/preview" | jq '{cmdb: (.cmdb_records|length), incidents: (.incidents|length)}'`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Confirm /api/v1/health reports tls_enabled: true, mtls_enabled: true, audit_log_file: true, and mcp_enabled: true.',
      'Confirm /api/v1/auth/me returns sso_enabled: true once OIDC env vars are configured.',
      'Run make fuzz && make bench-budget to verify parser resilience and <25MB 500-proc overhead budget.',
    ],
    demoTab: 'compliance',
  },
  {
    slug: 'backend-ai-reachability',
    category: 'Operations & Security',
    title: 'Backend Brokers, AI/LLM ML-BOM, In-Memory Reachability & Top-3 Fixes',
    shortTitle: 'Kafka · AI ML-BOM · Reachability',
    subtitle:
      'Go beyond application languages: audit live Kafka/RabbitMQ/Elasticsearch/Vault fleets, detect Shadow AI LLMs & unsafe pickle weights, cut CVE noise with passive /proc/<pid>/maps in-memory reachability, and simulate Top-3 Fixes blast-radius reduction.',
    readTime: '6 min',
    audiences: ['AppSec', 'Platform / SRE', 'AI Security', 'CISO / Eng Leadership'],
    table: {
      title: 'v2.0.0 Signal-Over-Noise & Infrastructure Capabilities',
      headers: ['Capability', 'Passive Mechanism (Zero Mutate)', 'Console / API Surface'],
      rows: [
        ['Backend Infra & Brokers', 'Passive JAR/binary/config inspection for Kafka, RabbitMQ, ES/OpenSearch, Valkey, NATS, ClickHouse, Cassandra, etcd, Vault, Consul, Traefik, Kong, Keycloak, Jenkins, Spark/Flink, Prometheus/Grafana.', 'Runtimes Matrix, Legacy & EOL Radar (30 backend lifecycles), Runtime Hardening (kafka-plaintext, search-unauthenticated, infra-control-exposed).'],
        ['In-Memory Loaded Reachability', 'Read-only Linux /proc/<pid>/maps & /proc/<pid>/fd scan stamps karon:loaded_in_memory=true on actively loaded .jar/.so/.node/.py artifacts.', 'Vulnerabilities -> Loaded in Memory (N) filter + emerald CONFIRMED LOADED / IN MEMORY badges.'],
        ['AI / LLM & Shadow AI + ML-BOM', 'Detects Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM, Qdrant, Milvus, Weaviate, ChromaDB + --model/.gguf weights + /dev/nvidia* GPUs.', 'CycloneDX 1.5 machine-learning-model components (pkg:huggingface/...) + Hardening (shadow-ai-exposed, unsafe-ml-pickle).'],
        ['SBOM Drift Diff & Top-3 Fixes', 'Diffs consecutive stored SBOM snapshots per app & ranks package upgrades by KEVs + Confirmed-Loaded CVEs + live Attack Paths broken.', 'App Detail -> SBOM Drift Diff (GET /api/v1/apps/{id}/sbom-diff) & Vulnerabilities -> Top-3 Fixes card (GET /api/v1/remediation/impact).'],
      ],
    },
    sections: [
      {
        id: 'backend-eol-sync',
        title: '1. Enable Live Backend EOL Sync & Conntrack Flow Capture',
        summary:
          'Karon ships with 30 offline-first backend infrastructure EOL lifecycles built in and can optionally refresh them daily from endoflife.date. On Linux hosts with bursty short-lived DB/broker connections, enable read-only --net-conntrack.',
        codeBlocks: [
          {
            label: 'Server live EOL sync + agent read-only conntrack mode',
            language: 'bash',
            code: `# 1. Start karon-server with 24h background endoflife.date refresh (offline-safe fallback):
./bin/karon-server --addr=:8080 --db="$KARON_DB" --web-dir=web/dist \\
  --eol-sync-interval=24h --alert-cooldown=6h

# 2. On Linux brokers / Kubernetes nodes, enable opt-in read-only /proc/net/nf_conntrack capture:
karon-agent --server="https://karon.internal:8080" --net-conntrack --app="data-platform" --env="prod"`,
          },
        ],
      },
      {
        id: 'in-memory-reachability-impact',
        title: '2. Cut CVE Noise with In-Memory Reachability & Top-3 Fixes Simulator',
        summary:
          'On Linux hosts, karon-agent automatically inspects /proc/<pid>/maps and /proc/<pid>/fd (bounded read-only) to confirm which vulnerable JARs, shared objects, and packages are actually loaded in live process memory — then ranks the highest-leverage upgrades across your estate.',
        callout: {
          tone: 'security',
          title: 'Zero Debugger Attach · Zero Workload Overhead',
          body: 'Karon never calls ptrace, never attaches JVM agents, and never slows down target workloads — it passively reads kernel /proc maps & FD symlinks under strict 4 MiB / 512-FD caps.',
        },
        codeBlocks: [
          {
            label: 'Query Confirmed-Loaded CVEs, SBOM Drift Diff & Top-3 Fixes via API',
            language: 'bash',
            code: `# 1. Fetch only CVEs confirmed loaded in live process memory:
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/vulnerabilities?severity=LOADED" | jq '.[].id'

# 2. Simulate the Top-3 highest-impact package upgrades (CISA KEVs + Attack Paths broken):
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/remediation/impact?limit=3" | jq '.summary'

# 3. Inspect side-by-side SBOM additions, removals, and version bumps since the last sweep:
curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/apps/payments-api::prod/sbom-diff" | jq '{added, upgraded, removed}'`,
          },
        ],
      },
      {
        id: 'shadow-ai-ml-bom',
        title: '3. Audit Shadow AI Inference Servers & Unsafe Pickle Model Weights',
        summary:
          'Detect unauthorized Ollama (:11434), vLLM (:8000), Triton, TGI, llama.cpp, LiteLLM, and vector DB instances across GPU/CPU fleets automatically — emitting CycloneDX 1.5 ML-BOM entries and flagging exposed endpoints or arbitrary-code-execution .pkl/.pt weights.',
        codeBlocks: [
          {
            label: 'Dry-run AI/LLM & ML-BOM discovery on a GPU host',
            language: 'bash',
            code: `# Inspect live AI runtimes, served models, ML-BOM PURLs & Shadow AI findings locally:
karon-agent --once --dry-run --app="ml-inference-gpu" --env="prod" | \\
  jq '{ai_procs: [.processes[] | {runtime, framework, model: .entrypoint, exposure}],
       ml_bom: [.sbom.components[] | select(.type=="machine-learning-model") | {name, purl}],
       ai_findings: [.security_findings[] | select(.check_id | test("ai|pickle")) | {check_id, severity, title}]}'`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Open Vulnerabilities (CVEs) to inspect the Top-3 Fixes Blast-Radius Impact Simulator card and toggle Loaded in Memory (N).',
      'Open any Application -> SBOM Drift Diff tab to verify side-by-side dependency additions, removals, and version bumps.',
      'Open Runtime Hardening to review kafka-plaintext, search-unauthenticated, infra-control-exposed, shadow-ai-exposed, and unsafe-ml-pickle findings.',
    ],
    demoTab: 'vulnerabilities',
  },
];

export function findDocGuide(slug: string): DocGuide {
  return DOC_GUIDES.find((g) => g.slug === slug) || DOC_GUIDES[0];
}
