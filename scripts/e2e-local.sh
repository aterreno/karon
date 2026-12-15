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
curl -fsS "http://127.0.0.1:${PORT}/metrics" >"$TMP_DIR/metrics.txt"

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
const metrics = fs.readFileSync(tmpDir + "/metrics.txt", "utf8");

const appNames = new Set(apps.map(a => a.name));
const assert = (cond, msg) => { if (!cond) { console.error("FAIL:", msg); process.exit(1); } };

assert(auth.authenticated === true && auth.sso_enabled === false, "unexpected auth/me status: " + JSON.stringify(auth));
assert(Array.isArray(changes), "expected array from /api/v1/changes");
assert(Array.isArray(certs), "expected array from /api/v1/certificates");
assert(dora.framework === "dora" && dora.sha256_digest && dora.controls.length >= 4, "invalid DORA compliance pack");
assert(scorecards.org_grade && Array.isArray(scorecards.teams) && scorecards.teams.length >= 1, "invalid /api/v1/scorecards response");
assert(licenses.risk_counts && typeof licenses.total_components === "number", "invalid /api/v1/licenses response");
assert(policies.total_rules === 6 && (policies.overall_status === "PASS" || policies.overall_status === "FAIL"), "invalid /api/v1/policies/evaluate response");
assert(search.total_hits >= 1 && search.incident_brief_markdown.includes("lodash"), "invalid /api/v1/search?q=lodash response");
assert(backstage.includes("apiVersion: backstage.io/v1alpha1") && backstage.includes("name: demo-node-api"), "invalid Backstage YAML export");
assert(metrics.includes("karon_apps_total") && metrics.includes("karon_tls_certs_expired_total") && metrics.includes("karon_org_hygiene_score"), "missing Prometheus metrics");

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
