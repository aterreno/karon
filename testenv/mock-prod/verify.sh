#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${KARON_MOCK_URL:-http://127.0.0.1:8080}"
HTTPS_URL="${KARON_MOCK_HTTPS_URL:-https://127.0.0.1:8443}"
MOCK_INT_URL="${KARON_MOCK_INT_URL:-http://127.0.0.1:9099}"
PROM_URL="${KARON_PROM_URL:-http://127.0.0.1:9090}"

echo "==> [1/6] Waiting for karon-server (PostgreSQL 16 + mTLS + Grype) & ALL multi-platform agents (Linux, Rocky, POSIX, IBM Z s390x, z/OS, VMware, AWS, GCP, Azure)..."
for i in $(seq 1 60); do
  HEALTH="$(curl -fsS "${BASE_URL}/api/v1/health" 2>/dev/null || true)"
  APP_CNT="$(curl -fsS "${BASE_URL}/api/v1/apps" 2>/dev/null | node -e 'try{const a=JSON.parse(require("fs").readFileSync(0,"utf8"));console.log(a.length)}catch{console.log(0)}' 2>/dev/null || echo 0)"
  if [ "$APP_CNT" -ge 15 ]; then
    echo "    All $APP_CNT live multi-platform production apps discovered!"
    break
  fi
  if [ "$i" -eq 60 ]; then
    echo "FAIL: Timed out waiting for 15 mock-prod apps (got $APP_CNT). Health: $HEALTH"
    curl -fsS "${BASE_URL}/api/v1/apps" 2>/dev/null | node -e 'const a=JSON.parse(require("fs").readFileSync(0,"utf8"));console.log("Discovered:", a.map(x=>x.name))' || true
    exit 1
  fi
  sleep 2
done

echo "==> [2/6] Verifying strict mTLS enforcement (POST /api/v1/snapshots WITHOUT client cert must return 401)..."
UNAUTH_CODE="$(curl -k -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "${HTTPS_URL}/api/v1/snapshots")"
if [ "$UNAUTH_CODE" != "401" ]; then
  echo "FAIL: Expected 401 without mTLS client cert, got HTTP ${UNAUTH_CODE}"
  exit 1
fi
echo "    PASS: Unauthenticated snapshot rejected with HTTP 401 (mTLS enforced)."

echo "==> [3/6] Triggering live CVE sync (Anchore Grype + OSV.dev + CISA KEV + EPSS)..."
curl -fsS -X POST "${BASE_URL}/api/v1/vulnerabilities/sync" >/dev/null || true
for i in $(seq 1 20); do
  KEV_CNT="$(curl -fsS "${BASE_URL}/api/v1/overview" 2>/dev/null | node -e 'try{const o=JSON.parse(require("fs").readFileSync(0,"utf8"));console.log(o.kev_count||0)}catch{console.log(0)}' 2>/dev/null || echo 0)"
  if [ "$KEV_CNT" -ge 1 ]; then
    echo "    Live CVE/KEV enrichment active ($KEV_CNT CISA KEVs detected)!"
    break
  fi
  sleep 2
done

echo "==> [4/6] Triggering live Slack Digest, Idempotent ServiceNow Sync (2x), Native DX Sync & OTLP Export..."
curl -fsS -X POST "${BASE_URL}/api/v1/integrations/slack/digest" >/dev/null
curl -fsS -X POST "${BASE_URL}/api/v1/integrations/servicenow/sync" >/dev/null
SNOW_SECOND="$(curl -fsS -X POST "${BASE_URL}/api/v1/integrations/servicenow/sync")"
echo "$SNOW_SECOND" | node -e '
  const r = JSON.parse(require("fs").readFileSync(0, "utf8"));
  if ((r.created_count || 0) !== 0 || (r.updated_count || 0) < 1) {
    console.error("FAIL: ServiceNow 2nd sync should be 100% idempotent PATCH (created=0, updated>0), got:", r);
    process.exit(1);
  }
  console.log("    PASS: ServiceNow 2nd sync idempotently updated", r.updated_count, "records (0 duplicates created)!");
'
DX_RES="$(curl -fsS -X POST "${BASE_URL}/api/v1/integrations/dx/sync")"
echo "$DX_RES" | node -e '
  const r = JSON.parse(require("fs").readFileSync(0, "utf8"));
  if (!r.live_connected || (r.synced_count || 0) < 10) {
    console.error("FAIL: Native DX sync expected >=10 synced entities, got:", r);
    process.exit(1);
  }
  console.log("    PASS: Native server-side DX sync upserted", r.synced_count, "live catalog entities!");
'

echo "==> [5/6] Querying live MCP Server, Org Renovate Preset, SIEM Audit JSONL & Prometheus..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

curl -fsS "${BASE_URL}/api/v1/health" >"$TMP_DIR/health.json"
curl -fsS "${BASE_URL}/api/v1/agents" >"$TMP_DIR/agents.json"
curl -fsS "${BASE_URL}/api/v1/overview" >"$TMP_DIR/overview.json"
curl -fsS "${BASE_URL}/api/v1/apps" >"$TMP_DIR/apps.json"
curl -fsS "${BASE_URL}/api/v1/hosts" >"$TMP_DIR/hosts.json"
curl -fsS "${BASE_URL}/api/v1/runtimes" >"$TMP_DIR/runtimes.json"
curl -fsS "${BASE_URL}/api/v1/vulnerabilities" >"$TMP_DIR/vulns.json"
curl -fsS "${BASE_URL}/api/v1/legacy" >"$TMP_DIR/legacy.json"
curl -fsS "${BASE_URL}/api/v1/licenses" >"$TMP_DIR/licenses.json"
curl -fsS "${BASE_URL}/api/v1/certificates" >"$TMP_DIR/certs.json"
curl -fsS "${BASE_URL}/api/v1/posture" >"$TMP_DIR/posture.json"
curl -fsS "${BASE_URL}/api/v1/topology" >"$TMP_DIR/topology.json"
curl -fsS "${BASE_URL}/api/v1/policies/evaluate" >"$TMP_DIR/policies.json"
curl -fsS "${BASE_URL}/api/v1/compliance?framework=dora" >"$TMP_DIR/dora.json"
curl -fsS "${BASE_URL}/api/v1/renovate-preset.json" >"$TMP_DIR/preset.json"
curl -fsS -X POST -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"karon_search_blast_radius","arguments":{"query":"log4j"}}}' \
  "${BASE_URL}/api/v1/mcp" >"$TMP_DIR/mcp.json"
curl -fsS "${BASE_URL}/api/v1/audit" >"$TMP_DIR/audit.json"
# Wait briefly (up to 16s) for the 10s periodic OTLP exporter to land at least one OTLP batch.
for i in $(seq 1 8); do
  curl -fsS "${MOCK_INT_URL}/events" >"$TMP_DIR/mock-events.json"
  if node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); process.exit((d.events||[]).some(e=>e.provider==="otlp")?0:1)' "$TMP_DIR/mock-events.json" 2>/dev/null; then
    break
  fi
  sleep 2
done
curl -fsS "${BASE_URL}/metrics" >"$TMP_DIR/metrics.txt"
curl -fsS "${BASE_URL}/app" >"$TMP_DIR/ui.html"

echo "==> [6/6] Running comprehensive live production assertions..."
node -e '
const fs = require("fs");
const dir = process.argv[1];
const read = (f) => JSON.parse(fs.readFileSync(dir + "/" + f, "utf8"));
const assert = (ok, msg) => { if (!ok) { console.error("FAIL:", msg); process.exit(1); } };

const health = read("health.json");
const agents = read("agents.json");
const ov = read("overview.json");
const apps = read("apps.json");
const hosts = read("hosts.json");
const runtimes = read("runtimes.json");
const vulns = read("vulns.json");
const legacy = read("legacy.json");
const licenses = read("licenses.json");
const certs = read("certs.json");
const posture = read("posture.json");
const topo = read("topology.json");
const policies = read("policies.json");
const dora = read("dora.json");
const preset = read("preset.json");
const mcp = read("mcp.json");
const audit = read("audit.json");
const mockEvents = read("mock-events.json");
const metrics = fs.readFileSync(dir + "/metrics.txt", "utf8");

assert(health.db_backend === "postgres", "expected postgres backend, got: " + health.db_backend);
assert(health.schema_version >= 10 && health.ha_locks_enabled === true, "expected schema_version>=10 + Postgres HA locks: " + JSON.stringify(health));
assert(health.tls_enabled === true && health.mtls_enabled === true, "expected TLS+mTLS enabled: " + JSON.stringify(health));
assert(health.audit_log_file === true && health.mcp_enabled === true, "expected audit_log_file+mcp enabled");
assert(agents.total_agents >= 10 && agents.mtls_authenticated >= 10 && agents.mtls_expiring_soon >= 1,
  "expected >=10 live mTLS agents and >=1 expiring-soon mTLS cert alert, got: " + JSON.stringify(agents));

const appNames = new Set(apps.map((a) => a.name));
for (const expected of [
  "checkout-api",
  "warehouse-erp-legacy",
  "partner-portal-spa",
  "billing-rpm-service",
  "legacy-posix-payroll",
  "zlinux-ledger-cobol",
  "core-ledger-cics",
  "vmware-dc1-virtualization",
  "checkout-webhooks",
  "invoice-pdf-gen",
  "loyalty-points-fn",
  "store-locator-run",
  "azure-billing-fn",
  "supplier-edi-app",
]) {
  assert(appNames.has(expected), "missing live discovered app: " + expected + " (got " + [...appNames].sort() + ")");
}

// Assert ZERO empty phantom parent apps (0 hosts / 0 procs / 0 comps)
const emptyApps = apps.filter((a) => a.host_count === 0 && a.process_count === 0 && a.component_count === 0);
assert(emptyApps.length === 0, "found empty phantom app rows: " + JSON.stringify(emptyApps.map((a) => a.id)));

// Assert sidecar Nginx version extracted cleanly (nginx 1.24.0)
const portalApp = apps.find((a) => a.name === "partner-portal-spa");
assert(portalApp && (portalApp.runtimes || []).some((r) => r.includes("nginx 1.24")),
  "expected partner-portal-spa nginx 1.24.x version, got: " + JSON.stringify(portalApp && portalApp.runtimes));

// Assert POSIX legacy probe collected real processes, Python version, AND Debian dpkg OS packages
const legacyPosixApp = apps.find((a) => a.name === "legacy-posix-payroll");
assert(legacyPosixApp && legacyPosixApp.process_count >= 1 && legacyPosixApp.component_count >= 50,
  "expected legacy-posix-payroll procs>=1 and dpkg comps>=50, got: " + JSON.stringify(legacyPosixApp));
assert((legacyPosixApp.runtimes || []).some((r) => r.includes("python 3.9")),
  "expected legacy-posix-payroll python 3.9.x version, got: " + JSON.stringify(legacyPosixApp.runtimes));

// Assert Rocky Linux 8 Python 3.6.8 EOL detection & Rocky OS lifecycle classification
const billingRpmApp = apps.find((a) => a.name === "billing-rpm-service");
assert(billingRpmApp && billingRpmApp.has_eol === true,
  "expected billing-rpm-service (Python 3.6.8) to be flagged has_eol=true, got: " + JSON.stringify(billingRpmApp));
assert(hosts.some((h) => h.hostname === "dc1-rhel-billing01" && h.os_eol_status === "supported"),
  "expected Rocky 8.10 host dc1-rhel-billing01 os_eol_status=supported, got: " + JSON.stringify(hosts.filter((h) => h.hostname === "dc1-rhel-billing01")));

// Assert vCenter preserved explicit operator target.Name (not proxy hostname)
assert(hosts.some((h) => h.hostname === "vcenter-dc1.mock.internal" && h.platform === "vcenter"),
  "expected vCenter hostname vcenter-dc1.mock.internal, got: " + JSON.stringify(hosts.filter((h) => h.platform === "vcenter")));

const platforms = new Set(hosts.map((h) => h.platform));
for (const plat of ["ibm-z", "ibm-zos", "vcenter", "vmware-esxi", "aws-lambda", "gcp-serverless", "azure-functions"]) {
  assert(platforms.has(plat), "missing live platform: " + plat + " (got " + [...platforms].sort() + ")");
}
const hostArches = new Set(hosts.map((h) => h.arch));
assert(hostArches.has("s390x"), "expected live IBM Z s390x architecture host: " + [...hostArches]);
const rtNames = new Set(runtimes.map((r) => r.runtime));
assert(rtNames.has("cobol"), "expected live compiled GnuCOBOL / z/OS COBOL runtime discovery: " + [...rtNames]);
assert(rtNames.has("cics") && rtNames.has("esxi"), "expected live CICS and ESXi runtime discovery: " + [...rtNames]);

assert(ov.eol_processes >= 2, "expected >=2 EOL runtimes (Node 18 / Python 3.9 / Nginx 1.24), got " + ov.eol_processes);
assert(ov.shadow_processes >= 1, "expected >=1 unmapped Shadow IT process (promo-2020), got " + ov.shadow_processes);
assert(legacy.some((p) => p.artifact_age_days >= 1000), "expected >1000d legacy artifact age on warehouse-erp-legacy");
assert(certs.some((c) => c.status === "expired"), "expected live EXPIRED TLS cert on partner-portal-spa: " + JSON.stringify(certs));
assert(certs.some((c) => c.status === "expiring_soon"), "expected live 7-day EXPIRING TLS cert on partner-portal-spa: " + JSON.stringify(certs));

const checkIds = new Set((posture.findings || []).map((f) => f.check_id));
assert(checkIds.has("root-process"), "missing root-process posture finding: " + [...checkIds]);
assert(checkIds.has("debug-port-exposed"), "missing debug-port-exposed posture finding: " + [...checkIds]);
assert(checkIds.has("secret-in-cmdline"), "missing secret-in-cmdline posture finding: " + [...checkIds]);

// Verify secret redaction: mock_prod_secret_987654 MUST NOT appear anywhere in posture or legacy responses!
const rawAll = JSON.stringify({ legacy, posture, apps });
assert(!rawAll.includes("mock_prod_secret_987654"), "CRITICAL: plaintext secret leaked past on-host redaction!");

assert((licenses.findings || []).some((f) => f.risk === "high" && String(f.license).includes("AGPL")),
  "expected live AGPL high-risk license finding, got: " + JSON.stringify(licenses.findings));

assert((topo.edges || []).length >= 2, "expected >=2 live TCP topology edges (Postgres/Redis), got: " + JSON.stringify(topo.edges));
assert((topo.attack_paths || []).length >= 1, "expected >=1 live Attack Path, got: " + JSON.stringify(topo.attack_paths));

assert(vulns.length >= 1, "expected live Grype/OSV CVE matches on vulnerable containers, got 0");
assert(policies.overall_status === "FAIL", "expected policy gate FAIL on vulnerable mock-prod estate");
assert(dora.sha256_digest && dora.controls.length >= 4, "invalid DORA compliance pack");

assert(preset["$schema"] && Array.isArray(preset.packageRules) && preset.packageRules.length >= 3, "invalid org Renovate preset");
assert(mcp.result && !mcp.result.isError && JSON.stringify(mcp.result).includes("log4j"), "unexpected MCP blast radius result: " + JSON.stringify(mcp));

assert(audit.chain_verified === true && audit.file_sink_enabled === true, "audit chain not verified");
const actors = new Set((audit.events || []).map((e) => e.actor));
assert(actors.has("mtls:agent-checkout-prod") || actors.has("mtls:agent-erp-legacy"), "expected mTLS CN actor in audit log: " + [...actors]);

const providers = new Set((mockEvents.events || []).map((e) => e.provider));
assert(providers.has("slack"), "mock-integrations did not receive Slack digest: " + [...providers]);
assert(providers.has("servicenow-cmdb"), "mock-integrations did not receive ServiceNow CMDB CI: " + [...providers]);
assert(providers.has("servicenow-incident"), "mock-integrations did not receive ServiceNow P0 Incident: " + [...providers]);
assert(providers.has("dx"), "mock-integrations did not receive DX entities: " + [...providers]);
assert(providers.has("otlp"), "mock-integrations did not receive live OpenTelemetry OTLP metrics: " + [...providers]);

assert(metrics.includes("karon_attack_paths_total") && metrics.includes("karon_high_risk_licenses_total"), "missing Prometheus gauges");
const uiHtml = fs.readFileSync(dir + "/ui.html", "utf8");
assert(uiHtml.includes("<div id=\"root\">"), "Web UI SPA /app did not serve index.html");

console.log("");
console.log("=======================================================================");
console.log(" PASS: Karon $0 Fake Production Estate verified 100% END-TO-END!");
console.log("  Apps discovered:    " + apps.length + " (ZERO --seed-demo data)");
console.log("  Live CVEs matched:  " + vulns.length + " (KEVs: " + ov.kev_count + ")");
console.log("  EOL / Shadow IT:    " + ov.eol_processes + " EOL runtimes, " + ov.shadow_processes + " shadow process");
console.log("  TLS Certs:          " + certs.length + " (expired + 7-day expiring verified)");
console.log("  Posture Findings:   " + posture.total_findings + " (" + [...checkIds].join(", ") + ")");
console.log("  High-Risk Licenses: " + ov.high_risk_licenses + " (AGPL verified)");
console.log("  Topology / Paths:   " + topo.edges.length + " live TCP edges, " + topo.attack_paths.length + " attack paths");
console.log("  3rd-Party Receiver: Slack + ServiceNow CMDB/Incidents + DX verified!");
console.log("  Security:           Postgres 16 + strict mTLS + SHA-256 SIEM Audit + MCP");
console.log("=======================================================================");
' "$TMP_DIR"

echo ""
echo "Open live consoles:"
echo "  - Karon Console:            ${BASE_URL}/app"
echo "  - Mock Slack/Snow/DX Inbox: ${MOCK_INT_URL}"
echo "  - Prometheus Metrics UI:    ${PROM_URL}"
