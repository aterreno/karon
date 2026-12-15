#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEEP_RUNNING=false
SEED_DEMO=false
PORT=18080

for arg in "$@"; do
  case "$arg" in
    --keep-running) KEEP_RUNNING=true; PORT=8080 ;;
    --seed) SEED_DEMO=true ;;
    --port=*) PORT="${arg#*=}" ;;
  esac
done

TMP_DIR="$(mktemp -d)"
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

echo "==> [1/5] Building Karon binaries, web UI, and testenv Go service..."
cd "$ROOT_DIR"
go build -o "$TMP_DIR/karon-agent" ./cmd/karon-agent
go build -o "$TMP_DIR/karon-server" ./cmd/karon-server
(cd "$ROOT_DIR/testenv/apps/demo-go-svc" && go build -o "$TMP_DIR/demo-go-svc" .)

if [ ! -f "$ROOT_DIR/web/dist/index.html" ]; then
  npm --prefix "$ROOT_DIR/web" run build
fi

LISTEN_ADDR="127.0.0.1:${PORT}"
if [ "$KEEP_RUNNING" = true ]; then
  # Bind all interfaces in interactive dev-lab so local K8s (kind) and Linux VMs (lima) can report to the host
  LISTEN_ADDR=":${PORT}"
fi
echo "==> [2/5] Starting karon-server on http://127.0.0.1:${PORT} (bind=${LISTEN_ADDR})..."
SERVER_ARGS=("--addr=${LISTEN_ADDR}" "--db=${TMP_DIR}/karon-e2e.db" "--web-dir=${ROOT_DIR}/web/dist" "--cve-sync-interval=0")
if [ "$SEED_DEMO" = true ]; then
  SERVER_ARGS+=("--seed-demo")
fi
"$TMP_DIR/karon-server" "${SERVER_ARGS[@]}" >"$TMP_DIR/server.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

if ! curl -fsS "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1; then
  echo "ERROR: karon-server failed to start. Log:"
  cat "$TMP_DIR/server.log"
  exit 1
fi

echo "==> [3/5] Starting live test workloads (Node.js, Python 3, Go)..."
(cd "$ROOT_DIR/testenv/apps/demo-node-api" && PORT=19001 node "$ROOT_DIR/testenv/apps/demo-node-api/server.js" >"$TMP_DIR/node.log" 2>&1) &
PIDS+=($!)

HAS_PYTHON=false
if command -v python3 >/dev/null 2>&1; then
  HAS_PYTHON=true
  (cd "$ROOT_DIR/testenv/apps/demo-python-svc" && PORT=19002 python3 "$ROOT_DIR/testenv/apps/demo-python-svc/app.py" >"$TMP_DIR/python.log" 2>&1) &
  PIDS+=($!)
fi

(cd "$ROOT_DIR/testenv/apps/demo-go-svc" && PORT=19003 "$TMP_DIR/demo-go-svc" >"$TMP_DIR/go.log" 2>&1) &
PIDS+=($!)

sleep 1

echo "==> [4/5] Generating agent config & running karon-agent discovery..."
cat >"$TMP_DIR/agent.yaml" <<EOF
agent_id: "local-e2e-agent"
server_url: "http://127.0.0.1:${PORT}"
interval: 15s
app:
  name: "local-e2e-host"
  environment: "local-test"
  team: "qa-platform"
  owner: "dev@karon.local"
  business_unit: "Engineering"
  criticality: "tier-2"
app_mappings:
  - path_prefix: "${ROOT_DIR}/testenv/apps/demo-node-api"
    app_name: "demo-node-api"
  - path_prefix: "${ROOT_DIR}/testenv/apps/demo-python-svc"
    app_name: "demo-python-svc"
  - path_prefix: "${ROOT_DIR}/testenv/apps/demo-go-svc"
    app_name: "demo-go-svc"
scan:
  scan_os_packages: true
  scan_served_dirs: true
  use_syft: true
EOF

"$TMP_DIR/karon-agent" --config="$TMP_DIR/agent.yaml" --once

echo "==> [5/5] Verifying discovered apps, runtimes, served folders, SBOMs, and UI..."
UI_STATUS="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}/")"
if [ "$UI_STATUS" != "200" ]; then
  echo "FAIL: Expected React UI HTTP 200 at /, got $UI_STATUS"
  exit 1
fi

curl -fsS "http://127.0.0.1:${PORT}/api/v1/apps" >"$TMP_DIR/apps.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/runtimes" >"$TMP_DIR/runtimes.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/components?app_id=demo-node-api::local-test" >"$TMP_DIR/node-comps.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/components?app_id=demo-python-svc::local-test" >"$TMP_DIR/py-comps.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/apps/demo-node-api::local-test/sbom" >"$TMP_DIR/sbom.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/auth/me" >"$TMP_DIR/auth.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/changes" >"$TMP_DIR/changes.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/certificates" >"$TMP_DIR/certs.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/compliance?framework=dora" >"$TMP_DIR/dora.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/scorecards" >"$TMP_DIR/scorecards.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/licenses" >"$TMP_DIR/licenses.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/policies/evaluate" >"$TMP_DIR/policies.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/search?q=lodash" >"$TMP_DIR/search.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/apps/demo-node-api::local-test/backstage" >"$TMP_DIR/backstage.yaml"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/apps/demo-node-api::local-test/renovate" >"$TMP_DIR/renovate.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/apps/demo-node-api::local-test/ai-prompts" >"$TMP_DIR/ai-prompts.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/renovate-preset.json" >"$TMP_DIR/org-renovate-preset.json"
curl -fsS -X POST -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "http://127.0.0.1:${PORT}/api/v1/mcp" >"$TMP_DIR/mcp-tools.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/audit?format=jsonl" >"$TMP_DIR/audit.jsonl"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/topology" >"$TMP_DIR/topology.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/posture" >"$TMP_DIR/posture.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/vex?format=openvex" >"$TMP_DIR/openvex.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/briefing?format=html" >"$TMP_DIR/briefing.html"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/integrations/slack/digest" >"$TMP_DIR/slack.json"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/integrations/servicenow/preview" >"$TMP_DIR/servicenow.json"
curl -fsS "http://127.0.0.1:${PORT}/metrics" >"$TMP_DIR/metrics.txt"
"$TMP_DIR/karon-agent" --scan-image="dir:${ROOT_DIR}/testenv/apps/demo-node-api" --server="http://127.0.0.1:${PORT}" --policy-fail-on=critical >"$TMP_DIR/ci-gate.json"

node -e '
const fs = require("fs");
const tmpDir = process.argv[1];
const hasPython = process.argv[2] === "true";

const apps = JSON.parse(fs.readFileSync(tmpDir + "/apps.json", "utf8"));
const runtimes = JSON.parse(fs.readFileSync(tmpDir + "/runtimes.json", "utf8"));
const nodeComps = JSON.parse(fs.readFileSync(tmpDir + "/node-comps.json", "utf8"));
const pyComps = JSON.parse(fs.readFileSync(tmpDir + "/py-comps.json", "utf8"));
const sbom = JSON.parse(fs.readFileSync(tmpDir + "/sbom.json", "utf8"));
const auth = JSON.parse(fs.readFileSync(tmpDir + "/auth.json", "utf8"));
const changes = JSON.parse(fs.readFileSync(tmpDir + "/changes.json", "utf8"));
const certs = JSON.parse(fs.readFileSync(tmpDir + "/certs.json", "utf8"));
const dora = JSON.parse(fs.readFileSync(tmpDir + "/dora.json", "utf8"));
const scorecards = JSON.parse(fs.readFileSync(tmpDir + "/scorecards.json", "utf8"));
const licenses = JSON.parse(fs.readFileSync(tmpDir + "/licenses.json", "utf8"));
const policies = JSON.parse(fs.readFileSync(tmpDir + "/policies.json", "utf8"));
const search = JSON.parse(fs.readFileSync(tmpDir + "/search.json", "utf8"));
const backstage = fs.readFileSync(tmpDir + "/backstage.yaml", "utf8");
const renovate = JSON.parse(fs.readFileSync(tmpDir + "/renovate.json", "utf8"));
const aiPrompts = JSON.parse(fs.readFileSync(tmpDir + "/ai-prompts.json", "utf8"));
const orgPreset = JSON.parse(fs.readFileSync(tmpDir + "/org-renovate-preset.json", "utf8"));
const mcpTools = JSON.parse(fs.readFileSync(tmpDir + "/mcp-tools.json", "utf8"));
const auditJsonl = fs.readFileSync(tmpDir + "/audit.jsonl", "utf8");
const topology = JSON.parse(fs.readFileSync(tmpDir + "/topology.json", "utf8"));
const posture = JSON.parse(fs.readFileSync(tmpDir + "/posture.json", "utf8"));
const openvex = JSON.parse(fs.readFileSync(tmpDir + "/openvex.json", "utf8"));
const briefing = fs.readFileSync(tmpDir + "/briefing.html", "utf8");
const slack = JSON.parse(fs.readFileSync(tmpDir + "/slack.json", "utf8"));
const snow = JSON.parse(fs.readFileSync(tmpDir + "/servicenow.json", "utf8"));
const ciGate = JSON.parse(fs.readFileSync(tmpDir + "/ci-gate.json", "utf8"));
const metrics = fs.readFileSync(tmpDir + "/metrics.txt", "utf8");

const appNames = new Set(apps.map(a => a.name));
const assert = (cond, msg) => { if (!cond) { console.error("FAIL:", msg); process.exit(1); } };

assert(auth.authenticated === true && auth.sso_enabled === false, "unexpected auth/me status: " + JSON.stringify(auth));
assert(Array.isArray(changes), "expected array from /api/v1/changes");
assert(Array.isArray(certs), "expected array from /api/v1/certificates");
assert(dora.framework === "dora" && dora.sha256_digest && dora.controls.length >= 4, "invalid DORA compliance pack");
assert(scorecards.org_grade && Array.isArray(scorecards.teams) && scorecards.teams.length >= 1, "invalid /api/v1/scorecards response");
assert(licenses.risk_counts && typeof licenses.total_components === "number", "invalid /api/v1/licenses response");
assert(policies.total_rules === 7 && (policies.overall_status === "PASS" || policies.overall_status === "FAIL"), "invalid /api/v1/policies/evaluate response");
assert(search.total_hits >= 1 && search.incident_brief_markdown.includes("lodash"), "invalid /api/v1/search?q=lodash response");
assert(backstage.includes("apiVersion: backstage.io/v1alpha1") && backstage.includes("name: demo-node-api"), "invalid Backstage YAML export");
assert(renovate["$schema"] && Array.isArray(renovate.packageRules), "invalid renovate.json export");
assert(aiPrompts.claude_code_prompt && aiPrompts.copilot_prompt && aiPrompts.renovate_json, "invalid ai-prompts export");
assert(orgPreset["$schema"] && Array.isArray(orgPreset.packageRules), "invalid org renovate-preset.json export");
assert(mcpTools.result && Array.isArray(mcpTools.result.tools) && mcpTools.result.tools.length === 7, "invalid MCP tools/list response");
assert(auditJsonl.includes("snapshot.ingested") && auditJsonl.includes("entry_hash"), "invalid SHA-256 SIEM audit JSONL export");
assert(Array.isArray(topology.nodes) && Array.isArray(topology.attack_paths), "invalid /api/v1/topology response");
assert(typeof posture.total_findings === "number", "invalid /api/v1/posture response");
assert(openvex["@context"] === "https://openvex.dev/ns/v0.2.0", "invalid OpenVEX export");
assert(briefing.includes("Karon Executive Runtime"), "invalid HTML boardroom briefing");
assert(slack.summary_text && slack.slack_payload, "invalid Slack digest response");
assert(Array.isArray(snow.cmdb_records) && snow.cmdb_records.length >= 1, "invalid ServiceNow preview");
assert(ciGate.overall_status === "PASS", "expected pre-deploy CI image gate PASS on demo-node-api: " + JSON.stringify(ciGate));
assert(metrics.includes("karon_apps_total") && metrics.includes("karon_posture_findings_total") && metrics.includes("karon_org_hygiene_score"), "missing Prometheus metrics");

assert(appNames.has("demo-node-api"), "demo-node-api not discovered: " + [...appNames]);
assert(appNames.has("demo-go-svc"), "demo-go-svc not discovered: " + [...appNames]);
if (hasPython) assert(appNames.has("demo-python-svc"), "demo-python-svc not discovered: " + [...appNames]);

const allProcs = runtimes.flatMap(r => r.processes || []);
const nodeProc = allProcs.find(p => p.app_name === "demo-node-api" && p.runtime === "nodejs");
assert(nodeProc, "nodejs process for demo-node-api not found");
assert(nodeProc.served_dir.endsWith("testenv/apps/demo-node-api"), "unexpected node served_dir: " + nodeProc.served_dir);
assert(nodeProc.framework === "Express", "expected Express framework, got: " + nodeProc.framework);

const goProc = allProcs.find(p => p.app_name === "demo-go-svc" && p.runtime === "go");
assert(goProc, "go process for demo-go-svc not found");
assert(goProc.served_dir.endsWith("testenv/apps/demo-go-svc"), "unexpected go served_dir: " + goProc.served_dir);

if (hasPython) {
  const pyProc = allProcs.find(p => p.app_name === "demo-python-svc" && p.runtime === "python");
  assert(pyProc, "python process for demo-python-svc not found");
  assert(pyProc.served_dir.endsWith("testenv/apps/demo-python-svc"), "unexpected python served_dir: " + pyProc.served_dir);
}

const nodeCompNames = new Set(nodeComps.map(c => c.name + "@" + c.version));
assert(nodeCompNames.has("lodash@4.17.20"), "lodash@4.17.20 missing from demo-node-api SBOM components");
assert(nodeCompNames.has("axios@1.5.1"), "axios@1.5.1 missing from demo-node-api SBOM components");
if (hasPython) {
  const pyCompNames = new Set(pyComps.map(c => c.name + "@" + c.version));
  assert(pyCompNames.has("cryptography@41.0.4"), "cryptography@41.0.4 missing from demo-python-svc SBOM components");
}

assert(sbom.bomFormat === "CycloneDX" && sbom.specVersion === "1.5", "invalid CycloneDX SBOM export");

console.log("PASS: Verified live discovery of Node.js (" + nodeProc.runtime_version + "), Go (" + goProc.runtime_version + ")" + (hasPython ? ", Python" : "") + ", served folders, SBOM libraries, CycloneDX 1.5 export, and Web UI!");
' "$TMP_DIR" "$HAS_PYTHON"

if [ "$KEEP_RUNNING" = true ]; then
  echo ""
  echo "=================================================================="
  echo " Karon Local Lab is LIVE at:  http://127.0.0.1:${PORT}"
  echo " Running workloads: demo-node-api (:19001), demo-python-svc (:19002), demo-go-svc (:19003)"
  echo " Press Ctrl+C to stop all services cleanly."
  echo "=================================================================="
  "$TMP_DIR/karon-agent" --config="$TMP_DIR/agent.yaml" --interval=15s &
  PIDS+=($!)
  wait
fi
