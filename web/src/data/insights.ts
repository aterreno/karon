export interface InsightSection {
  id: string;
  heading: string;
  paragraphs: string[];
  code?: {
    label: string;
    content: string;
  };
  bullets?: string[];
  note?: string;
}

export interface InsightArticle {
  slug: string;
  category: 'Field Report' | 'Security Engineering' | 'Mainframe & Legacy' | 'AI Infrastructure' | 'Compliance';
  date: string;
  readTime: string;
  title: string;
  summary: string;
  heroImage?: string;
  heroCaption?: string;
  videoUrl?: string;
  relatedDocSlug: string;
  relatedDemoTab: string;
  keyFacts: { label: string; value: string }[];
  sections: InsightSection[];
}

export const INSIGHT_ARTICLES: InsightArticle[] = [
  {
    slug: 'three-cloud-mainframe-verification',
    category: 'Field Report',
    date: 'December 17, 2026',
    readTime: '7 min read',
    title: 'Zero Demo Data: Testing Karon Across AWS, GKE, Azure, and IBM Z',
    summary:
      'Before publishing Karon more widely, we turned off mock seed data and ran the agent against 15 real hosts across three clouds, Windows IIS, RHEL 9 SELinux, and IBM Z. Here is what worked and the nine bugs real infrastructure exposed.',
    heroImage: '/showcase/landscape-overview.webp',
    heroCaption: 'Live console capture with KARON_SEED_DEMO=false: 15 hosts, 48 apps, 21 runtimes, 4,837 SBOM libraries.',
    videoUrl: 'https://youtu.be/ekjd72LrMoQ',
    relatedDocSlug: 'cloud-serverless',
    relatedDemoTab: 'overview',
    keyFacts: [
      { label: 'Live hosts', value: '15 across 10 platforms' },
      { label: 'Distinct runtimes', value: '21 live processes' },
      { label: 'SBOM packages', value: '4,837 CycloneDX 1.5' },
      { label: 'Field bugs caught', value: '9 fixed in production' },
    ],
    sections: [
      {
        id: 'why-we-built-it',
        heading: 'Why unit tests and mock seeders were not enough',
        paragraphs: [
          'Every security tool looks clean against its own demo dataset. Real enterprise environments are messier: multiple Kubernetes pods sharing identical /app working directories, RHEL hosts with SELinux enforcing, Windows IIS worker pools, Java services launched via wildcard classpaths, and legacy IBM Z systems that never appear in cloud provider APIs.',
          'We built an ephemeral OpenTofu lab (github.com/karon-sh/karon-cloud-lab) that stands up real infrastructure across AWS eu-west-2, GCP europe-west2 (including a managed GKE cluster), Azure ukwest, and an IBM Z s390x + z/OSMF test harness, points every agent at a clean karon-server with KARON_SEED_DEMO=false, verifies the telemetry, and tears everything back down to $0/hr.',
        ],
      },
      {
        id: 'what-came-back',
        heading: 'What the live estate reported',
        paragraphs: [
          'Within two minutes of provisioning, the central server cataloged 15 real hosts spanning Ubuntu 24.04, Debian 12, Amazon Linux 2023, RHEL 9.8, Container-Optimized OS on GKE, Windows Server 2022, AWS Lambda, GCP Cloud Run, Azure Functions, Linux on IBM Z (s390x), and agentless IBM z/OS 2.4.',
          'Across 48 deployed services and 114 running processes, Karon extracted 4,837 CycloneDX 1.5 libraries and joined them with OSV.dev and Anchore Grype. Of 471 unique CVEs discovered, live TCP socket correlation and CISA KEV filtering immediately isolated three actively exploited, internet-reachable risks (Log4Shell CVE-2021-44228, CVE-2021-45046, and Spring4Shell CVE-2022-22965) alongside an Nginx TLS certificate expiring in nine days.',
        ],
        code: {
          label: 'Reproduce the full 3-cloud verification lab locally',
          content: `git clone https://github.com/karon-sh/karon-cloud-lab.git
cd karon-cloud-lab
make up-aws && make up-gcp ENABLE_GKE=true && make deploy-gke && make up-azure
make verify-aws   # asserts live hosts, SBOMs, KEVs, and attack paths
make down-all     # destroys all cloud resources back to $0.00/hr`,
        },
      },
      {
        id: 'nine-bugs',
        heading: 'Nine production edge cases caught by real hosts',
        paragraphs: [
          'Running against genuine cloud nodes exposed subtle assumptions that local unit tests never tripped. Every one of these fixes was folded back into karon-agent and karon-server:',
        ],
        bullets: [
          'Kubernetes multi-pod WORKDIR /app collisions: Two containers on the same node both served /app, causing SBOM deduplication to drop one app’s dependencies. Fixed by scoping extraction per app + Linux mount namespace and stamping karon:app on CycloneDX components.',
          'DaemonSet hostname attribution: Agents running inside a Kubernetes DaemonSet reported the ephemeral pod name instead of the worker node. Now prefers NODE_NAME from the Downward API.',
          'JVM wildcard classpaths: Services launched with java -cp /opt/app/lib/* pointed served_dir at lib/, missing parent pom.xml and gradle.lockfile manifests. The extractor now walks parent project roots safely.',
          'AWS Lambda ambient credentials: Replaced static-key-only assumptions with pure-Go EC2 IMDSv2, ECS Task Role, and EKS IRSA credential resolution.',
          'OSV.dev batch ordering under load: Large OS package lists could delay application library enrichment when upstream calls timed out. Application PURLs are now prioritized ahead of base OS packages, and partial batches are preserved.',
          'Windows cloud DMI detection: EC2 and Azure Windows VMs fell back to bare-metal because /sys/class/dmi does not exist on Windows. Added BIOS registry vendor inspection plus .NET packages.lock.json parsing.',
        ],
        note: 'All OpenTofu templates, cloud-init scripts, and assertion checks are Apache-2.0 at github.com/karon-sh/karon-cloud-lab so any engineering team can run the exact same verification against their own cloud accounts.',
      },
    ],
  },
  {
    slug: 'in-memory-reachability',
    category: 'Security Engineering',
    date: 'December 17, 2026',
    readTime: '6 min read',
    title: 'Why Disk-Only SBOMs Over-Alert: Passive Reachability via /proc/<pid>/maps',
    summary:
      'Container image and repository scanners flag every library sitting on disk, even dead JARs and unused build artifacts. Here is how Karon verifies whether a vulnerable package is actually loaded in memory without eBPF or ptrace.',
    heroImage: '/showcase/kev-blast-radius.webp',
    heroCaption: 'CISA KEV view joining live host attribution, served directories, and in-memory reachability.',
    relatedDocSlug: 'production-ops',
    relatedDemoTab: 'vulnerabilities',
    keyFacts: [
      { label: 'Kernel modules', value: 'None required' },
      { label: 'Process impact', value: 'Read-only /proc' },
      { label: 'Agent heap delta', value: '0.00 MB (500 procs)' },
      { label: 'False-positive cut', value: 'Separates disk vs. RAM' },
    ],
    sections: [
      {
        id: 'disk-vs-runtime',
        heading: 'The gap between "present on disk" and "executing in memory"',
        paragraphs: [
          'Most vulnerability backlogs are bloated by files that never execute. Base images ship dormant CLI utilities, fat tarballs leave old vendor directories behind, and build stages copy optional plugins that the running application never imports.',
          'Static reachability analyzers try to build call graphs from source code, which breaks the moment a service is vendor-packaged, compiled years ago, or missing source access. Dynamic eBPF tracers work well on modern kernels but are often blocked on older RHEL, SLES, IBM Z, or locked-down enterprise nodes.',
        ],
      },
      {
        id: 'proc-maps-and-fd',
        heading: 'Passive verification using Linux /proc/<pid>/maps and /proc/<pid>/fd',
        paragraphs: [
          'Every running Linux process already exposes the exact shared objects, memory-mapped JARs, Python C-extensions, and open library archives through procfs. Karon reads /proc/<pid>/maps and /proc/<pid>/fd with strictly read-only file descriptors, never calling ptrace, injecting JVM agents, or pausing the target process.',
          'During snapshot ingestion, karon-server cross-references each CycloneDX SBOM component against the process’s observed memory mappings and open file descriptors. Matches are promoted to CONFIRMED LOADED across both SQLite and PostgreSQL backends.',
        ],
        code: {
          label: 'Example procfs evidence observed passively for a running JVM',
          content: `# /proc/1842/maps (excerpt, read-only)
7f9a1c000000-7f9a1c042000 r--s 00000000 103:01 524918 /opt/payments/lib/log4j-core-2.14.1.jar
7f9a1c042000-7f9a1c051000 r--s 00000000 103:01 524919 /opt/payments/lib/log4j-api-2.14.1.jar

# Resulting Karon enrichment
CVE-2021-44228  CRITICAL  CISA KEV  EPSS 97.5%  [INTERNET-EXPOSED]  [CONFIRMED LOADED]`,
        },
      },
      {
        id: 'combining-with-impact',
        heading: 'Turning reachability into a Top-3 remediation queue',
        paragraphs: [
          'In-memory reachability is only half the picture. Karon combines four independent runtime signals for every CVE: whether the package is CONFIRMED LOADED, whether the process binds a non-loopback socket in /proc/net/tcp, whether the CVE is in CISA KEV with high EPSS probability, and whether an active TCP edge connects that workload to a datastore.',
          'The Impact Simulator ranks package upgrades by how many live KEVs, loaded CVEs, and attack paths disappear when you fix a single dependency, turning hundreds of rows into three concrete version bumps.',
        ],
      },
    ],
  },
  {
    slug: 'ibm-z-cobol-detection',
    category: 'Mainframe & Legacy',
    date: 'December 16, 2026',
    readTime: '5 min read',
    title: 'Finding Compiled COBOL on IBM Z Without Relying on Process Names',
    summary:
      'Compiled COBOL binaries on Linux for IBM Z rarely have "cobol" in argv[0]. Here is how karon-agent identifies them via ELF dynamic sections and libcob mappings alongside agentless IBM z/OSMF polling.',
    heroImage: '/showcase/mainframe-eol.webp',
    heroCaption: 'Legacy & EOL Radar showing IBM z/OS 2.4, CICS 5.5, Enterprise COBOL 6.2, and Db2 12.1.',
    relatedDocSlug: 'enterprise-mainframe',
    relatedDemoTab: 'legacy',
    keyFacts: [
      { label: 'LinuxONE binary', value: 'Static linux/s390x' },
      { label: 'z/OS collector', value: 'Agentless z/OSMF' },
      { label: 'Detection basis', value: 'ELF DT_NEEDED + maps' },
      { label: 'CGO dependencies', value: 'Zero (CGO_ENABLED=0)' },
    ],
    sections: [
      {
        id: 'why-argv-fails',
        heading: 'Why naive process-name matching misses core ledger workloads',
        paragraphs: [
          'Most discovery scripts inspect ps aux for strings like java, node, or python. On Linux for IBM Z (s390x / LinuxONE), GnuCOBOL and IBM COBOL for Linux compile down to native ELF executables named things like ledgerd, settle-batch, or payrun.',
          'If you only inspect process names, those mission-critical financial workloads vanish completely from your runtime inventory or get misclassified as generic C binaries.',
        ],
      },
      {
        id: 'elf-and-maps',
        heading: 'Inspecting ELF dynamic dependencies and /proc/sysinfo',
        paragraphs: [
          'Karon ships a native zero-CGO linux/s390x binary that parses /proc/sysinfo to capture IBM Z machine type, LPAR name, and hypervisor topology. For every running process, it inspects two read-only sources: the ELF dynamic section (DT_NEEDED entries via Go’s standard debug/elf package) and /proc/<pid>/maps.',
          'Whenever a binary links against libcob.so, libcob2_r, or IBM COBOL runtime libraries, Karon classifies the workload as compiled COBOL, records the runtime version and binary modification age, and emits CycloneDX components for the linked runtime and OS packages.',
        ],
        code: {
          label: 'Run the local s390x QEMU COBOL + z/OSMF lab on macOS or Linux',
          content: `# Builds a real s390x compiled COBOL daemon ("ledgerd") + z/OSMF mock LPAR
make mainframe-lab

# Or run the native static binary directly on a LinuxONE / z/VM host
./karon-agent-linux-s390x --once --dry-run`,
        },
      },
      {
        id: 'agentless-zos',
        heading: 'Classic z/OS via agentless z/OSMF REST polling',
        paragraphs: [
          'For classic z/OS LPARs where installing third-party daemons is out of the question, karon-agent runs remotely with --zosmf-only and queries z/OSMF REST APIs over TLS. It catalogs z/OS release level (flagging EOL releases like z/OS 2.4), active CICS regions, Db2 subsystems, IBM MQ queue managers, and USS WebSphere Liberty JVMs onto the exact same landscape console as Kubernetes.',
        ],
      },
    ],
  },
  {
    slug: 'shadow-ai-ml-bom',
    category: 'AI Infrastructure',
    date: 'December 17, 2026',
    readTime: '5 min read',
    title: 'Cataloging Shadow AI and Unsafe Pickle Checkpoints From Live Processes',
    summary:
      'Teams deploy local LLM servers, vector databases, and serialized model weights far faster than governance reviews can track them. Karon detects live AI runtimes and emits CycloneDX 1.5 ML-BOM entries automatically.',
    heroImage: '/showcase/attack-paths.webp',
    heroCaption: 'Live service topology mapping application workloads to datastores and exposed inference endpoints.',
    relatedDocSlug: 'backend-ai-reachability',
    relatedDemoTab: 'posture',
    keyFacts: [
      { label: 'AI engines', value: 'Ollama, vLLM, Triton, TGI' },
      { label: 'Vector stores', value: 'Qdrant, Milvus, ChromaDB' },
      { label: 'SBOM standard', value: 'CycloneDX 1.5 ML-BOM' },
      { label: 'Posture checks', value: 'Shadow AI & unsafe pickle' },
    ],
    sections: [
      {
        id: 'shadow-ai-problem',
        heading: 'How inference servers slip outside MLOps registries',
        paragraphs: [
          'Security teams often assume AI workloads live inside a central SageMaker or Vertex AI catalog. In practice, product teams frequently spin up Ollama, vLLM, llama.cpp, LiteLLM proxies, or Qdrant vector indexes directly on GPU VMs and Kubernetes nodes to prototype features, leaving them listening on 0.0.0.0.',
          'Because those workloads pull weights at runtime or mount model volumes outside Git, static repository scanning sees nothing.',
        ],
      },
      {
        id: 'ml-bom-discovery',
        heading: 'Passive ML-BOM extraction and pickle deserialization alerts',
        paragraphs: [
          'karon-agent recognizes live inference servers and vector databases from process binaries, flags, and model directories. It inspects loaded model manifests (GGUF, Safetensors, Hugging Face configs, and PyTorch checkpoints) and emits CycloneDX 1.5 machine-learning-model components alongside standard software packages.',
          'Two dedicated runtime hardening checks fire immediately on risky deployments: shadow-ai-exposed flags unauthenticated inference APIs bound to non-loopback interfaces, and unsafe-ml-pickle flags live .pkl / .pt checkpoints where safer .safetensors formats should be used to eliminate arbitrary code execution on deserialization.',
        ],
        code: {
          label: 'Inspect local AI runtimes and ML-BOM output with zero network writes',
          content: `karon-agent --once --dry-run | jq '.sbom.components[] | select(.type=="machine-learning-model")'`,
        },
      },
    ],
  },
  {
    slug: 'dora-pci-runtime-evidence',
    category: 'Compliance',
    date: 'December 15, 2026',
    readTime: '6 min read',
    title: 'Replacing CMDB Spreadsheets for EU DORA and PCI-DSS 4.0 Audits',
    summary:
      'Regulators increasingly ask for proof of what is running right now, not what was registered in a wiki six months ago. How continuous runtime snapshots, OpenVEX waivers, and hash-chained logs close the audit loop.',
    heroImage: '/showcase/compliance-dora-tls.webp',
    heroCaption: 'EU DORA technical readiness view with SHA-256 evidence digest and passive 9-day Nginx TLS expiry detection.',
    relatedDocSlug: 'production-ops',
    relatedDemoTab: 'compliance',
    keyFacts: [
      { label: 'Frameworks', value: 'DORA, PCI 4.0, ISO, NIS2' },
      { label: 'Triage format', value: 'OpenVEX v0.2.0' },
      { label: 'Audit log', value: 'SHA-256 hash-chained' },
      { label: 'TLS radar', value: 'Passive PEM/JKS expiry' },
    ],
    sections: [
      {
        id: 'cmdb-drift',
        heading: 'Why manual asset registers fail modern resilience audits',
        paragraphs: [
          'EU DORA (Articles 8 through 10) and PCI-DSS v4.0 (Requirements 6.3.2 and 6.3.3) expect a current inventory of bespoke and third-party software, timely tracking of end-of-life platforms, and verifiable triage for critical vulnerabilities.',
          'Manually maintained CMDBs drift the week after an audit closes. Teams upgrade a container base image, forget an internal Tomcat VM, or renew an Nginx TLS certificate manually without updating the spreadsheet.',
        ],
      },
      {
        id: 'continuous-evidence',
        heading: 'Continuous evidence directly from running hosts',
        paragraphs: [
          'Karon evaluates compliance controls continuously against live snapshots rather than manual questionnaires. Every exported report includes a deterministic SHA-256 digest of the underlying evidence payload, covering EOL OS and runtimes, internet-exposed CISA KEVs, passive TLS certificate expiration windows, and documented OpenVEX v0.2.0 waivers.',
          'Every agent ingestion, VEX decision, and administrative action is written to an append-only, SHA-256 hash-chained SIEM audit log so compliance teams can prove record integrity on demand.',
        ],
        code: {
          label: 'Export a signed EU DORA readiness report from the API',
          content: `curl -fsS -H "Authorization: Bearer \${KARON_READ_API_KEY}" \\
  "https://karon.internal:8080/api/v1/compliance?framework=dora" | jq '{score: .score_percent, digest: .sha256_digest}'`,
        },
      },
    ],
  },
];

export function findInsightArticle(slug?: string): InsightArticle | undefined {
  if (!slug) return undefined;
  return INSIGHT_ARTICLES.find((a) => a.slug === slug);
}
