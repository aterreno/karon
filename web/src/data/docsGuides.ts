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
  category: 'Start Here' | 'Deployment Playbooks' | 'Enterprise & Legacy' | 'Operations & Security';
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
  "https://github.com/aterreno/karon/releases/latest/download/karon-agent-linux-\${ARCH}"
chmod +x /tmp/karon-agent

# Inspects live processes, served folders, TLS certs, & CycloneDX SBOM locally (sends NOTHING):
/tmp/karon-agent --once --dry-run --app="sandbox-host" --env="dev" --team="platform-eng"`,
          },
          {
            label: 'macOS (Apple Silicon) — Zero-Go binary OR Go install (works even if ~/go/bin is not in PATH)',
            language: 'bash',
            code: `# Option A — Direct macOS binary (no Go required):
curl -fsSL -o /tmp/karon-agent \\
  https://github.com/aterreno/karon/releases/latest/download/karon-agent-darwin-arm64
chmod +x /tmp/karon-agent
/tmp/karon-agent --once --dry-run --app="my-workstation" --env="dev"

# Option B — Via Go (uses full GOPATH/bin path so zsh/bash always finds it):
go install github.com/aterreno/karon/cmd/karon-agent@latest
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
  ghcr.io/aterreno/karon-server:latest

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
            code: `git clone https://github.com/aterreno/karon.git
cd karon
brew bundle          # optional on macOS: installs Go, Node, Syft, Grype, kind, Lima
make dev-lab         # karon-server + live Node, Python & Go workloads + karon-agent

# Additional realistic local test labs:
make docker-lab      # Alpine Linux containers + Anchore Syft + Anchore Grype
make k8s-lab         # Real local kind Kubernetes cluster + hostPID DaemonSet
make vm-lab          # Real Ubuntu 24.04 Lima VM with backdated 2021 legacy service
make mainframe-lab   # Real linux/s390x compiled COBOL daemon + z/OSMF REST emulator
make test-guides     # Spins up clean Docker/Linux/Postgres/Helm/Cosign boxes to verify ALL 7 guides & tears down`,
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
            label: 'Single-node SQLite + Node DaemonSet',
            language: 'bash',
            code: `git clone https://github.com/aterreno/karon.git && cd karon

helm upgrade --install karon ./deploy/helm/karon \\
  -n karon-system --create-namespace

kubectl -n karon-system rollout status deploy/karon-server ds/karon-agent`,
          },
          {
            label: 'Production HA: External PostgreSQL + Google Workspace SSO + Auth Secrets',
            language: 'bash',
            code: `# 1. Create Kubernetes Secrets (never store credentials in values.yaml)
kubectl -n karon-system create secret generic karon-pg-secret \\
  --from-literal=postgres-dsn="postgres://karon:STRONG_PASS@pg.internal:5432/karon?sslmode=require"

kubectl -n karon-system create secret generic karon-auth \\
  --from-literal=api-key="$(openssl rand -hex 24)" \\
  --from-literal=read-api-key="$(openssl rand -hex 24)"

kubectl -n karon-system create secret generic karon-google-sso \\
  --from-literal=google-client-id="YOUR_CLIENT_ID.apps.googleusercontent.com" \\
  --from-literal=google-client-secret="YOUR_CLIENT_SECRET" \\
  --from-literal=session-secret="$(openssl rand -hex 32)"

# 2. Install HA release (2 replicas, RollingUpdate, Google SSO domain allow-list)
helm upgrade --install karon ./deploy/helm/karon \\
  -n karon-system \\
  --set server.replicas=2 \\
  --set server.storage.type=postgres \\
  --set server.storage.existingSecret=karon-pg-secret \\
  --set server.auth.existingSecret=karon-auth \\
  --set server.auth.google.enabled=true \\
  --set server.auth.google.existingSecret=karon-google-sso \\
  --set server.auth.google.redirectUrl="https://karon.example.org/auth/google/callback" \\
  --set server.auth.google.allowedDomains="example.org" \\
  --set agent.existingAuthSecret=karon-auth`,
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
            code: `kubectl apply -f https://raw.githubusercontent.com/aterreno/karon/main/deploy/k8s/server.yaml
kubectl apply -f https://raw.githubusercontent.com/aterreno/karon/main/deploy/k8s/daemonset.yaml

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
  --certificate-identity-regexp='https://github\\.com/aterreno/karon/.*' \\
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \\
  ghcr.io/aterreno/karon-server:latest

cosign verify \\
  --certificate-identity-regexp='https://github\\.com/aterreno/karon/.*' \\
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \\
  ghcr.io/aterreno/karon-agent:latest`,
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
            label: 'Standard Linux VM / Bare-Metal install',
            language: 'bash',
            code: `curl -fsSL https://raw.githubusercontent.com/aterreno/karon/main/scripts/install-agent.sh | \\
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
            code: `curl -fsSL https://raw.githubusercontent.com/aterreno/karon/main/scripts/install-agent.sh | \\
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
  -Uri "https://github.com/aterreno/karon/releases/latest/download/karon-agent-windows-amd64.exe" \`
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

irm https://raw.githubusercontent.com/aterreno/karon/main/scripts/install-agent.ps1 | iex`,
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
        ['AWS Lambda', '--aws-lambda-only', 'lambda:ListFunctions', 'Runtime (nodejs18.x, python3.9, java11), Architecture, Layers, Memory, LastModified age.'],
        ['Google Cloud', '--gcp-only', 'roles/cloudfunctions.viewer + roles/run.viewer', 'Cloud Functions v2 runtimes & Cloud Run images, regions, update timestamps.'],
        ['Microsoft Azure', '--azure-only', 'Reader (Microsoft.Web/sites)', 'Azure Functions & App Service linuxFxVersion / netFrameworkVersion, region, last modified.'],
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
  ghcr.io/aterreno/karon-agent:latest --once`,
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
  ghcr.io/aterreno/karon-agent:latest --once`,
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
  ghcr.io/aterreno/karon-agent:latest --once`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Filter Hosts & OS by aws-lambda, gcp-serverless, or azure-functions to confirm discovered serverless inventory.',
      'Check Legacy & EOL Radar for functions still running deprecated runtimes (e.g. nodejs18.x, dotnet6, python3.8).',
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
  https://github.com/aterreno/karon/releases/latest/download/karon-agent-aix-ppc64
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
  https://github.com/aterreno/karon/releases/latest/download/karon-agent-linux-s390x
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
    slug: 'production-ops',
    category: 'Operations & Security',
    title: 'Production Hardening, PostgreSQL, Google SSO, Monitoring & APIs',
    shortTitle: 'Hardening, SSO & APIs',
    subtitle:
      'Everything required to pass enterprise InfoSec review: PostgreSQL HA, Google Workspace OIDC SSO (preserving zero-login Demo Mode), mTLS, Prometheus metrics, Slack/Teams alerts, AI Modernization LLM, and DORA/PCI-DSS audit packs.',
    readTime: '6 min',
    audiences: ['InfoSec', 'Platform Architects', 'Compliance / Audit', 'SRE'],
    table: {
      title: 'Key karon-server Environment Variables',
      headers: ['Environment Variable', 'Default', 'Purpose'],
      rows: [
        ['KARON_DB', 'karon.db', 'SQLite file path OR PostgreSQL DSN (postgres://user:pass@host:5432/karon?sslmode=require).'],
        ['KARON_API_KEY / KARON_READ_API_KEY', '(none)', 'Constant-time Bearer auth for agent POST /snapshots and optional read/metrics APIs.'],
        ['KARON_GOOGLE_CLIENT_ID / SECRET', '(demo mode)', 'Enables Google Workspace OIDC SSO (/auth/google/login). Leave unset to keep zero-login Demo Mode.'],
        ['KARON_GOOGLE_ALLOWED_DOMAINS', '(any)', 'Comma-separated Google Workspace domain allow-list (e.g. example.org).'],
        ['KARON_WEBHOOK_URL', '(none)', 'Deduplicated Slack / MS Teams / JSON webhook alerts for new CRITICAL & CISA KEV CVEs + weekly digests.'],
        ['KARON_DIGEST_INTERVAL', '0 (manual)', 'Optional recurring Slack Block Kit executive digest interval (e.g. 168h for weekly).'],
        ['KARON_SERVICENOW_INSTANCE / USER / PASSWORD', '(preview)', 'Optional live ServiceNow Table API credentials for pushing cmdb_ci_appl & P0 security incidents.'],
        ['KARON_POLICY_FILE', '(built-in)', 'Optional YAML file overriding Karon’s 7 built-in runtime governance policy rules (/api/v1/policies/evaluate).'],
        ['KARON_RBAC_FILE', '(open/admin)', 'Optional YAML file mapping Google SSO users/domains to admin, security_auditor, or team_member roles.'],
        ['KARON_LLM_PROVIDER / KEY / ENDPOINT', '(offline)', 'Optional gemini, openai, or air-gapped ollama LLM for executive modernization narratives.'],
        ['KARON_POD_TTL / KARON_HOST_TTL', '2h / 72h', 'Automatic janitor pruning stale terminated K8s/Docker pods and decommissioned VMs.'],
      ],
    },
    sections: [
      {
        id: 'postgres-ha',
        title: '1. PostgreSQL HA Stack (Docker Compose / Kubernetes)',
        summary:
          'Switch from embedded SQLite to PostgreSQL 15/16 simply by passing a postgres:// DSN in KARON_DB. All schema migrations, SHA-256 SBOM deduplication, drift timelines, and compliance SQL queries run natively via pure-Go pgx/v5.',
        codeBlocks: [
          {
            label: 'Run Karon + PostgreSQL 16 locally',
            language: 'bash',
            code: `docker compose -f deploy/docker-compose.postgres.yml up --build`,
          },
        ],
      },
      {
        id: 'google-sso',
        title: '2. Enable Google Workspace SSO (OIDC) While Keeping Demo Mode',
        summary:
          'Create an OAuth 2.0 Web Client in Google Cloud Console with authorized redirect URI https://<your-karon-host>/auth/google/callback. Sessions are stored in HMAC-SHA256 signed HttpOnly cookies (zero database session table overhead).',
        callout: {
          tone: 'tip',
          title: 'Demo Mode Stays Instant',
          body: 'Whenever KARON_GOOGLE_CLIENT_ID and KARON_GOOGLE_CLIENT_SECRET are unset, Karon stays in zero-login Demo / Open Read mode automatically — ideal for public sandboxes and local dev labs.',
        },
        codeBlocks: [
          {
            label: 'Google SSO configuration on karon-server',
            language: 'bash',
            code: `export KARON_GOOGLE_CLIENT_ID="123456.apps.googleusercontent.com"
export KARON_GOOGLE_CLIENT_SECRET="GOCSPX-..."
export KARON_GOOGLE_REDIRECT_URL="https://karon.example.org/auth/google/callback"
export KARON_GOOGLE_ALLOWED_DOMAINS="example.org"
export KARON_SESSION_SECRET="$(openssl rand -hex 32)"

./bin/karon-server --addr=:8080 --db="$KARON_DB" --web-dir=web/dist`,
          },
        ],
      },
      {
        id: 'prometheus-compliance',
        title: '3. Prometheus Metrics, Compliance Audit Packs & AI Playbooks',
        summary:
          'Scrape /metrics directly into Prometheus/Grafana and automate DORA, PCI-DSS 4.0, ISO 27001:2022, and NIS2 evidence exports from CI or GRC pipelines.',
        codeBlocks: [
          {
            label: 'Key Prometheus metrics & REST API automation',
            language: 'bash',
            code: `# 1. Prometheus scrape metrics (KEV, Exploitable, EOL, Expiring/Expired TLS Certs):
curl -fsS https://karon.internal:8080/metrics | grep '^karon_'

# 2. Download tamper-evident SHA-256 EU DORA or PCI-DSS 4.0 compliance audit pack:
curl -fsS "https://karon.internal:8080/api/v1/compliance?framework=dora" | jq '{score_percent, sha256_digest, failed_controls}'
curl -fsS "https://karon.internal:8080/api/v1/compliance?framework=pci-dss" > pci-audit-evidence.json

# 3. Query highest-priority exploitable CVEs (CISA KEV + EPSS >= 10% + reachable):
curl -fsS "https://karon.internal:8080/api/v1/vulnerabilities?severity=EXPLOITABLE" | jq '.[].id'

# 4. Generate grounded P0/P1/P2 AI Modernization Brief for an application:
curl -fsS "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/remediation" | jq -r '.markdown_report'

# 5. Export executive inventory CSV:
curl -fsS "https://karon.internal:8080/api/v1/export/inventory.csv" -o karon-inventory.csv

# 6. Enforce Runtime Policy-as-Code gate in CI/CD (exits non-zero if any HIGH/CRITICAL rule fails):
curl -fsS "https://karon.internal:8080/api/v1/policies/evaluate?fail_on=high" | jq -e '.overall_status == "PASS"'

# 7. Query Open-Source License Risk (AGPL / GPL / BSL / SSPL), Team Scorecards & Backstage YAML:
curl -fsS "https://karon.internal:8080/api/v1/licenses?risk=high" | jq '.findings'
curl -fsS "https://karon.internal:8080/api/v1/scorecards" | jq '{org_score, org_grade, teams}'
curl -fsS "https://karon.internal:8080/api/v1/apps/order-fulfilment-api::prod/backstage" > catalog-info.yaml

# 8. Zero-Day Global Blast Radius Search & Instant Markdown Incident Brief:
curl -fsS "https://karon.internal:8080/api/v1/search?q=CVE-2021-44228" | jq -r '.incident_brief_markdown'

# 9. Pre-Deploy CI Container Image Gate (exits code 2 on KEV / AGPL / EOL / critical posture violation):
karon-agent --scan-image="ghcr.io/your-org/app:v1.2" --server="https://karon.internal:8080" --policy-fail-on=high

# 10. Export OpenVEX v0.2.0 triage statements, CTO Boardroom HTML Briefing, Slack Digest & ServiceNow Preview:
curl -fsS "https://karon.internal:8080/api/v1/vex?format=openvex" -o karon-openvex.json
curl -fsS "https://karon.internal:8080/api/v1/briefing?format=html" -o karon-boardroom-briefing.html
curl -fsS -X POST "https://karon.internal:8080/api/v1/integrations/slack/digest" | jq '{sent, delivery_note}'
curl -fsS "https://karon.internal:8080/api/v1/integrations/servicenow/preview" | jq '{cmdb: (.cmdb_records|length), incidents: (.incidents|length)}'

# 11. Pull production-grounded Mend Renovate config & Claude Code / GitHub Copilot fix prompts:
curl -fsS "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/renovate" -o renovate.json
curl -fsS "https://karon.internal:8080/api/v1/apps/warehouse-erp-legacy::prod/ai-prompts" | jq -r '.claude_code_prompt'`,
          },
        ],
      },
    ],
    verifyChecklist: [
      'Confirm /api/v1/auth/me returns sso_enabled: true once Google OAuth env vars are configured.',
      'Verify TLS certificates, high-risk licenses, and org hygiene score export cleanly in /metrics.',
      'Test /api/v1/policies/evaluate?fail_on=high in CI and download a Signed Evidence (.json) compliance pack.',
    ],
    demoTab: 'compliance',
  },
];

export function findDocGuide(slug: string): DocGuide {
  return DOC_GUIDES.find((g) => g.slug === slug) || DOC_GUIDES[0];
}
