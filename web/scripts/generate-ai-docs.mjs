import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '..');
const DIST_DIR = path.join(WEB_DIR, 'dist');
const SITE_URL = 'https://karon.sh';

function resolveVersion() {
  const fromEnv = (process.env.VITE_KARON_VERSION || '').trim().replace(/^v/, '');
  if (fromEnv) return fromEnv;
  try {
    const v = fs.readFileSync(path.resolve(WEB_DIR, '../VERSION'), 'utf8').trim().replace(/^v/, '');
    if (v) return v;
  } catch {
    // ignore
  }
  return '2.0.0';
}

async function loadTsModule(relPath) {
  const entry = path.join(WEB_DIR, relPath);
  const res = await build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'node',
    target: 'es2022',
  });
  const code = res.outputFiles[0].text;
  const dataUrl = `data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`;
  return import(dataUrl);
}

function writeOut(relPath, content) {
  const full = path.join(DIST_DIR, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content.trimEnd() + '\n', 'utf8');
}

function renderPlatformMd(version) {
  return `# Karon v${version} — Platform Architecture & Specifications

> Open-source (Apache-2.0) read-only runtime discovery daemon (\`karon-agent\`), central CycloneDX 1.5 SBOM / ML-BOM & CVE server (\`karon-server\`), and web console.

## Core Facts
- **License**: Apache-2.0 (free self-hosted forever; optional Karon Cloud SaaS & Enterprise federation)
- **Live Demo (no login)**: https://demo.karon.sh/
- **Homepage**: ${SITE_URL}/
- **Source Code**: https://github.com/karon-sh/karon
- **Open-Source 3-Cloud + IBM Z Verification Lab**: https://github.com/karon-sh/karon-cloud-lab
- **2-Minute Live Proof Video (15 real hosts, zero demo data)**: https://youtu.be/ekjd72LrMoQ
- **Binary Footprint**: Single zero-CGO static Go binary (\`CGO_ENABLED=0\`), \`<10 MiB\` RAM, \`GOMAXPROCS(1)\`, \`0.00 MB\` retained heap delta across 500 processes
- **Safety Model**: Strictly read-only inspection (never writes to application directories or signals workloads); on-host CLI secret redaction before JSON leaves the host; mTLS X.509 agent auth; OIDC SSO + 3-tier RBAC; PostgreSQL 16 RLS; SHA-256 hash-chained SIEM audit log

## Three-Stage Architecture
1. **Collect (\`karon-agent\`)**: Crawls live processes, served directories, TLS certificates, \`/proc/<pid>/maps\` & \`/proc/<pid>/fd\` in-memory reachability, and \`/proc/net/tcp\` connections. Emits CycloneDX 1.5 SBOMs and ML-BOMs natively (offline-capable) or via Syft, scrubs secrets on-host, and ships gzipped JSON over mTLS.
2. **Correlate (\`karon-server\`)**: Pure-Go SQLite (\`modernc.org/sqlite\`) or PostgreSQL 16 HA (1,000+ snapshots/sec). Enriches PURLs against OSV.dev, optional Anchore Grype, CISA KEV, FIRST.org EPSS, and live \`endoflife.date\` cycles. Computes service-to-datastore attack paths and SBOM drift diffs.
3. **Act & Prove**: RBAC-scoped console, Top-3 Fixes Blast-Radius Impact Simulator (\`GET /api/v1/remediation/impact\`), SBOM Drift Diff (\`GET /api/v1/apps/{id}/sbom-diff\`), org-wide Mend Renovate presets (\`GET /api/v1/renovate-preset.json\`), read-only MCP Server (\`POST /api/v1/mcp\` + air-gapped stdio), Slack/Teams/Jira/PagerDuty/ServiceNow/DX connectors, and EU DORA / PCI-DSS 4.0 / ISO 27001 / NIS2 compliance evidence exports.

## Detected Runtimes, Brokers, AI & Mainframe
- **Application Runtimes**: Java, Kotlin, Scala, Node.js, Bun, Deno, TypeScript, Python (pip/uv/Poetry), Go, Rust, .NET / IIS (w3wp), PHP, Ruby, Elixir, Swift, C/C++ ELF
- **Frontend & Static Bundles**: Nginx & Apache served roots, React, Angular, Vue, and CDN scripts (jQuery, Axios, Lodash) parsed directly from served HTML/JS
- **Backend Brokers, Data & Infra**: Kafka, ZooKeeper, RabbitMQ, ActiveMQ, Redpanda, NATS, Pulsar, Elasticsearch, OpenSearch, Postgres, Redis, Valkey, Memcached, ClickHouse, Cassandra, Vault, Consul, etcd, Envoy, Traefik, Kong, HAProxy
- **AI & ML Infrastructure (ML-BOM)**: Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM, Qdrant, Milvus, Weaviate, ChromaDB (flags \`shadow-ai-exposed\` and \`unsafe-ml-pickle\` \`.pkl\`/\`.pt\` files)
- **Mainframe & Legacy**: Compiled COBOL on LinuxONE (\`linux/s390x\` ELF \`DT_NEEDED\` + \`libcob\` mappings), agentless IBM z/OSMF (z/OS 2.4 EOL, CICS, Db2, IBM MQ, WebSphere Liberty), IBM AIX 7.1–7.3 (\`aix/ppc64\` \`oslevel\`/\`lslpp\`), Kernel 2.6 POSIX SSH probe

## Supported Environments
- **Kubernetes**: Read-only hostPID DaemonSet via Cosign-signed OCI Helm chart (\`oci://ghcr.io/karon-sh/charts/karon\`), EKS/GKE/AKS/OpenShift, \`/version\` EOL, Service/Ingress topology
- **Linux & Bare Metal**: Static binaries for \`amd64\`, \`arm64\`, \`s390x\`, \`ppc64le\` across RHEL, SLES, Oracle Linux, Ubuntu, Debian, Alpine (SELinux enforcing verified)
- **Windows Server & IIS**: Native Windows service (\`windows/amd64\`), IIS \`w3wp\` pools, \`.NET\` \`packages.lock.json\`, BIOS cloud DMI detection
- **Cloud Serverless & Managed PaaS**: Agentless collectors for AWS (Lambda, RDS/Aurora, MSK, ElastiCache, EKS), GCP (Cloud Run/Functions, Cloud SQL, Memorystore, GKE), and Azure (Functions, App Service, Postgres, Redis, AKS)
- **VMware**: Agentless vCenter & ESXi (6.0–8.0) EOL and inventory polling

## Quick Install
\`\`\`bash
# Read-only Linux / macOS dry-run (zero writes, zero egress)
curl -fsSL https://karon.sh/install.sh | sudo sh
karon-agent --once --dry-run

# Kubernetes Cosign-signed OCI Helm chart
helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon -n karon-system --create-namespace

# Docker local server with demo estate
docker run -d --name karon-server -p 8080:8080 -e KARON_SEED_DEMO=true ghcr.io/karon-sh/karon-server:latest
\`\`\`
`;
}

function renderInsightMd(article) {
  const lines = [
    `# ${article.title}`,
    '',
    `> ${article.summary}`,
    '',
    `- **Category**: ${article.category}`,
    `- **Published**: ${article.date} (${article.readTime})`,
    `- **Canonical URL**: ${SITE_URL}/insights/${article.slug}`,
  ];
  if (article.videoUrl) {
    lines.push(`- **Walkthrough Video**: ${article.videoUrl}`);
  }
  if (article.keyFacts?.length) {
    lines.push('', '## Key Facts');
    for (const f of article.keyFacts) {
      lines.push(`- **${f.label}**: ${f.value}`);
    }
  }
  for (const sec of article.sections) {
    lines.push('', `## ${sec.heading}`);
    for (const p of sec.paragraphs) {
      lines.push('', p);
    }
    if (sec.bullets?.length) {
      lines.push('');
      for (const b of sec.bullets) {
        lines.push(`- ${b}`);
      }
    }
    if (sec.code) {
      lines.push('', `### ${sec.code.label}`, '', '```bash', sec.code.content, '```');
    }
    if (sec.note) {
      lines.push('', `> Note: ${sec.note}`);
    }
  }
  lines.push('', `Related playbook: ${SITE_URL}/docs/${article.relatedDocSlug}.md`);
  return lines.join('\n');
}

function renderGuideMd(guide) {
  const lines = [
    `# ${guide.title}`,
    '',
    `> ${guide.subtitle}`,
    '',
    `- **Category**: ${guide.category}`,
    `- **Read Time**: ${guide.readTime}`,
    `- **Audiences**: ${(guide.audiences || []).join(', ')}`,
    `- **Canonical URL**: ${SITE_URL}/docs/${guide.slug}`,
  ];

  if (guide.table) {
    lines.push('', `## ${guide.table.title}`, '');
    lines.push(`| ${guide.table.headers.join(' | ')} |`);
    lines.push(`| ${guide.table.headers.map(() => '---').join(' | ')} |`);
    for (const row of guide.table.rows) {
      lines.push(`| ${row.map((c) => String(c).replace(/\|/g, '\\|')).join(' | ')} |`);
    }
  }

  for (const sec of guide.sections) {
    lines.push('', `## ${sec.title}`, '', sec.summary);
    if (sec.callout) {
      lines.push('', `> **${sec.callout.title}**: ${sec.callout.body}`);
    }
    if (sec.bullets?.length) {
      lines.push('');
      for (const b of sec.bullets) {
        lines.push(`- ${b}`);
      }
    }
    if (sec.codeBlocks?.length) {
      for (const cb of sec.codeBlocks) {
        lines.push('', `### ${cb.label}`, '', `\`\`\`${cb.language || ''}`, cb.code, '```');
      }
    }
  }

  if (guide.verifyChecklist?.length) {
    lines.push('', '## Verification Checklist', '');
    for (const item of guide.verifyChecklist) {
      lines.push(`- [ ] ${item}`);
    }
  }

  return lines.join('\n');
}

async function main() {
  if (!fs.existsSync(DIST_DIR)) {
    throw new Error(`dist directory not found at ${DIST_DIR}. Run vite build first.`);
  }

  const version = resolveVersion();
  const { INSIGHT_ARTICLES } = await loadTsModule('src/data/insights.ts');
  const { DOC_GUIDES } = await loadTsModule('src/data/docsGuides.ts');

  const platformMd = renderPlatformMd(version);
  writeOut('platform.md', platformMd);

  const validDocSlugs = new Set(DOC_GUIDES.map((g) => g.slug));
  const insightFiles = [];
  for (const article of INSIGHT_ARTICLES) {
    if (!validDocSlugs.has(article.relatedDocSlug)) {
      throw new Error(`Insight "${article.slug}" references unknown doc slug "${article.relatedDocSlug}"`);
    }
    const md = renderInsightMd(article);
    writeOut(`insights/${article.slug}.md`, md);
    insightFiles.push({ article, md });
  }

  const guideFiles = [];
  for (const guide of DOC_GUIDES) {
    const md = renderGuideMd(guide);
    writeOut(`docs/${guide.slug}.md`, md);
    guideFiles.push({ guide, md });
  }

  // 1. /llms.txt (llmstxt.org standard index)
  const llmsTxt = [
    `# Karon (v${version})`,
    '',
    '> Open-source (Apache-2.0) read-only runtime discovery daemon, CycloneDX 1.5 SBOM & ML-BOM extractor, passive in-memory reachability verifier, and CISA KEV attack-path atlas across Kubernetes, Linux, Windows IIS, cloud serverless/PaaS, VMware, IBM AIX, and IBM Z mainframes.',
    '',
    'For a single-file ingestion of all Karon architecture specs, engineering field reports, and deployment guides, fetch:',
    `- [Complete Karon Knowledge Base (llms-full.txt)](${SITE_URL}/llms-full.txt)`,
    '',
    '## Core Pages',
    `- [Platform Architecture & Specifications](${SITE_URL}/platform.md): Three-stage data flow, <10 MiB resource guarantees, supported runtimes/OS matrix, and Community/Cloud/Enterprise editions.`,
    `- [Interactive Live Console](https://demo.karon.sh/): Live 18-container enterprise demo environment (no login required).`,
    `- [GitHub Repository (Apache-2.0)](https://github.com/karon-sh/karon): Source code, Cosign-signed binaries, GHCR containers, and OCI Helm chart.`,
    `- [Open-Source 3-Cloud + IBM Z Verification Lab](https://github.com/karon-sh/karon-cloud-lab): Reproducible OpenTofu testbed across AWS, GCP/GKE, Azure, Windows IIS, and IBM Z.`,
    `- [2-Minute Narrated Live Proof Video](https://youtu.be/ekjd72LrMoQ): 15 real hosts with zero demo seed data.`,
    '',
    '## Engineering Insights & Field Reports',
    ...insightFiles.map(
      ({ article }) =>
        `- [${article.title}](${SITE_URL}/insights/${article.slug}.md): ${article.summary}`
    ),
    '',
    '## Engineering Documentation & Deployment Playbooks',
    ...guideFiles.map(
      ({ guide }) =>
        `- [${guide.title}](${SITE_URL}/docs/${guide.slug}.md): ${guide.subtitle}`
    ),
    '',
    '## Direct Installers & Machine Endpoints',
    `- Linux / macOS Installer: ${SITE_URL}/install.sh`,
    `- Windows PowerShell Installer: ${SITE_URL}/install.ps1`,
    `- Ultra-Legacy POSIX Probe (Kernel 2.6 / AIX 7.1): ${SITE_URL}/legacy-probe.sh`,
    `- Read-Only Production MCP Server (self-hosted): POST /api/v1/mcp or karon-server --mcp-stdio`,
  ].join('\n');
  writeOut('llms.txt', llmsTxt);

  // 2. /llms-full.txt (complete concatenated corpus for 1-shot LLM / RAG ingestion)
  const llmsFull = [
    `# Karon v${version} — Complete Technical Reference (llms-full.txt)`,
    '',
    `Source: ${SITE_URL}/llms-full.txt`,
    'License: Apache-2.0',
    '',
    '---',
    '',
    platformMd,
    '',
    '---',
    '',
    '# Engineering Insights & Field Reports',
    '',
    ...insightFiles.flatMap(({ md }) => [md, '', '---', '']),
    '# Engineering Documentation & Deployment Playbooks',
    '',
    ...guideFiles.flatMap(({ md }) => [md, '', '---', '']),
  ].join('\n');
  writeOut('llms-full.txt', llmsFull);

  // 3. /robots.txt (explicitly welcoming AI & search crawlers)
  const robotsTxt = `# Karon — Open-Source Runtime, SBOM & CVE Atlas
# Machine-readable LLM index: ${SITE_URL}/llms.txt
# Complete single-file corpus: ${SITE_URL}/llms-full.txt

User-agent: *
Allow: /

User-agent: GPTBot
Allow: /

User-agent: OAI-SearchBot
Allow: /

User-agent: ChatGPT-User
Allow: /

User-agent: ClaudeBot
Allow: /

User-agent: Claude-Web
Allow: /

User-agent: PerplexityBot
Allow: /

User-agent: Google-Extended
Allow: /

Sitemap: ${SITE_URL}/sitemap.xml
`;
  writeOut('robots.txt', robotsTxt);

  // 4. /sitemap.xml
  const today = new Date().toISOString().slice(0, 10);
  const urls = [
    { loc: `${SITE_URL}/`, priority: '1.0' },
    { loc: `${SITE_URL}/platform`, priority: '0.9' },
    { loc: `${SITE_URL}/platform.md`, priority: '0.7' },
    { loc: `${SITE_URL}/insights`, priority: '0.9' },
    ...insightFiles.flatMap(({ article }) => [
      { loc: `${SITE_URL}/insights/${article.slug}`, priority: '0.8' },
      { loc: `${SITE_URL}/insights/${article.slug}.md`, priority: '0.6' },
    ]),
    ...guideFiles.flatMap(({ guide }) => [
      { loc: `${SITE_URL}/docs/${guide.slug}`, priority: '0.8' },
      { loc: `${SITE_URL}/docs/${guide.slug}.md`, priority: '0.6' },
    ]),
    { loc: `${SITE_URL}/llms.txt`, priority: '0.8' },
    { loc: `${SITE_URL}/llms-full.txt`, priority: '0.8' },
  ];

  const sitemapXml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...urls.map(
      (u) =>
        `  <url>\n    <loc>${u.loc}</loc>\n    <lastmod>${today}</lastmod>\n    <priority>${u.priority}</priority>\n  </url>`
    ),
    '</urlset>',
  ].join('\n');
  writeOut('sitemap.xml', sitemapXml);

  const fullKb = (Buffer.byteLength(llmsFull, 'utf8') / 1024).toFixed(1);
  console.log(
    `[ai-docs] generated llms.txt, llms-full.txt (${fullKb} KB), robots.txt, sitemap.xml (${urls.length} URLs), platform.md, ${insightFiles.length} insights/*.md, ${guideFiles.length} docs/*.md`
  );
}

main().catch((err) => {
  console.error('[ai-docs] failed:', err);
  process.exit(1);
});
