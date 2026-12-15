#!/usr/bin/env bash
# Karon Reproducible Clean-Box Guide Verification Suite
# Spins up clean ephemeral containers (Alpine, Ubuntu, Postgres 16, Helm, Cosign, GHCR Karon),
# executes the real commands from all 7 Engineering Guides, asserts outputs, and tears everything down cleanly.
#
# Usage:
#   ./scripts/verify-guides.sh           # or: make test-guides
#   SKIP_COSIGN=1 ./scripts/verify-guides.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
NET_NAME="karon-gv-net-$$"
CONTAINERS=()
PIDS=()
PASSED=0
FAILED=0

cleanup() {
  echo ""
  echo "==> Tearing down all ephemeral clean-box environments..."
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  for c in "${CONTAINERS[@]:-}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  chmod -R u+w "$TMP_DIR" 2>/dev/null || true
  rm -rf "$TMP_DIR"
  echo "==> Teardown complete (zero leftover containers or temp files)."
}
trap cleanup EXIT INT TERM

pass() {
  PASSED=$((PASSED + 1))
  echo "  [PASS] $1"
}

fail() {
  FAILED=$((FAILED + 1))
  echo "  [FAIL] $1" >&2
  exit 1
}

wait_http() {
  local url="$1"
  for _ in $(seq 1 40); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is required to run clean-box guide verification." >&2
  exit 1
fi

echo "=================================================================="
echo " Karon Clean-Box Guide Verification Suite (All 7 Guides)"
echo "=================================================================="
docker network create "$NET_NAME" >/dev/null

# Build local karon-agent binary for CLI flag & mock z/OSMF tests
echo "==> Preparing fresh local karon-agent build..."
(cd "$ROOT_DIR" && go build -o "$TMP_DIR/karon-agent-local" ./cmd/karon-agent)

# ------------------------------------------------------------------
# GUIDE 1: Quick Start, Dry-Run & Public GHCR Server
# ------------------------------------------------------------------
echo ""
echo "==> [Guide 1/7] Quick Start, Dry-Run & Docker Server"

# 1A. Clean Alpine container executing the exact Linux auto-arch curl dry-run command
docker run --rm alpine:3.21 sh -c '
  apk add --no-cache curl >/dev/null 2>&1
  ARCH="$(uname -m | sed "s/x86_64/amd64/;s/aarch64/arm64/")"
  curl -fsSL -o /tmp/karon-agent "https://github.com/aterreno/karon/releases/latest/download/karon-agent-linux-${ARCH}"
  chmod +x /tmp/karon-agent
  /tmp/karon-agent --once --dry-run --app="sandbox-host" --env="dev" --team="platform-eng"
' > "$TMP_DIR/g1-alpine-dryrun.json" 2>"$TMP_DIR/g1-alpine.err"

node -e '
  const fs = require("fs");
  const snap = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (snap.host.os !== "linux") throw new Error("expected linux os, got " + snap.host.os);
  if (snap.sbom.bomFormat !== "CycloneDX") throw new Error("missing CycloneDX SBOM");
  if (snap.app.name !== "sandbox-host") throw new Error("unexpected app name: " + snap.app.name);
' "$TMP_DIR/g1-alpine-dryrun.json"
pass "1A. Clean Alpine Linux container: curl release binary + --once --dry-run emitted valid CycloneDX JSON"

# 1B. Clean isolated GOPATH go install test (works even when ~/go/bin is NOT in PATH!)
GOPATH_ISOLATED="$TMP_DIR/clean-gopath"
GOPATH="$GOPATH_ISOLATED" go install github.com/aterreno/karon/cmd/karon-agent@latest >/dev/null 2>&1
GOPATH="$GOPATH_ISOLATED" bash -c '
  "$(go env GOPATH)/bin/karon-agent" --once --dry-run --app="my-workstation" --env="dev"
' > "$TMP_DIR/g1-goinstall-dryrun.json" 2>"$TMP_DIR/g1-goinstall.err"

node -e '
  const fs = require("fs");
  const snap = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (snap.app.name !== "my-workstation") throw new Error("unexpected app name");
  if (snap.sbom.bomFormat !== "CycloneDX") throw new Error("missing CycloneDX SBOM");
' "$TMP_DIR/g1-goinstall-dryrun.json"
pass "1B. Clean isolated GOPATH: go install + \"\$(go env GOPATH)/bin/karon-agent\" --once --dry-run succeeded"

# 1C. Clean GHCR karon-server container (SQLite + demo seed)
SRV_SQLITE="karon-gv-server-$$"
CONTAINERS+=("$SRV_SQLITE")
docker run -d --name "$SRV_SQLITE" --network "$NET_NAME" --network-alias karon-gv-server \
  -p 18091:8080 \
  -e KARON_SEED_DEMO=true -e KARON_ENABLE_GRYPE=false \
  ghcr.io/aterreno/karon-server:latest >/dev/null
wait_http "http://127.0.0.1:18091/healthz" || fail "GHCR karon-server failed to become healthy"
curl -fsS "http://127.0.0.1:18091/api/v1/overview" | grep -q '"total_apps"' || fail "overview JSON missing total_apps"
curl -fsS -o /dev/null "http://127.0.0.1:18091/app" || fail "/app returned non-200"
curl -fsS -o /dev/null "http://127.0.0.1:18091/docs/getting-started" || fail "/docs/getting-started returned non-200"
pass "1C. Clean GHCR karon-server:latest booted & served /healthz, /api/v1/overview, /app, and /docs/*"

# ------------------------------------------------------------------
# GUIDE 2: Kubernetes & Official Helm Chart + Sigstore Cosign
# ------------------------------------------------------------------
echo ""
echo "==> [Guide 2/7] Kubernetes, Official Helm Chart & Cosign Verification"

# 2A. Clean alpine/helm container: lint + template SQLite & HA PostgreSQL + Google SSO
docker run --rm -v "$ROOT_DIR/deploy/helm/karon:/chart:ro" alpine/helm:3.17.1 lint /chart >/dev/null
docker run --rm -v "$ROOT_DIR/deploy/helm/karon:/chart:ro" alpine/helm:3.17.1 template karon /chart \
  --set server.replicas=2 \
  --set server.storage.type=postgres \
  --set server.storage.existingSecret=karon-pg-secret \
  --set server.auth.existingSecret=karon-auth \
  --set server.auth.google.enabled=true \
  --set server.auth.google.existingSecret=karon-google-sso \
  --set server.auth.google.redirectUrl="https://karon.example.org/auth/google/callback" \
  --set server.auth.google.allowedDomains="example.org" \
  --set agent.existingAuthSecret=karon-auth > "$TMP_DIR/helm-ha.yaml"

grep -q "KARON_GOOGLE_CLIENT_ID" "$TMP_DIR/helm-ha.yaml" || fail "Helm HA template missing Google SSO env"
grep -q "kind: DaemonSet" "$TMP_DIR/helm-ha.yaml" || fail "Helm template missing agent DaemonSet"
pass "2A. Clean alpine/helm container: helm lint & HA Postgres+SSO helm template succeeded"

# 2B. Raw K8s manifest URLs on GitHub
curl -fsSI "https://raw.githubusercontent.com/aterreno/karon/main/deploy/k8s/server.yaml" >/dev/null
curl -fsSI "https://raw.githubusercontent.com/aterreno/karon/main/deploy/k8s/daemonset.yaml" >/dev/null
pass "2B. Raw Kubernetes manifests (server.yaml & daemonset.yaml) reachable on GitHub"

# 2C. Clean Sigstore Cosign container verifying signed GHCR images
if [ "${SKIP_COSIGN:-0}" != "1" ]; then
  docker run --rm ghcr.io/sigstore/cosign/cosign:v2.4.1 verify \
    --certificate-identity-regexp='https://github\.com/aterreno/karon/.*' \
    --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
    ghcr.io/aterreno/karon-server:latest >/dev/null 2>&1 || fail "Cosign verify failed for karon-server:latest"
  docker run --rm ghcr.io/sigstore/cosign/cosign:v2.4.1 verify \
    --certificate-identity-regexp='https://github\.com/aterreno/karon/.*' \
    --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
    ghcr.io/aterreno/karon-agent:latest >/dev/null 2>&1 || fail "Cosign verify failed for karon-agent:latest"
  pass "2C. Clean Cosign container verified keyless Sigstore signatures on both GHCR images"
fi

# ------------------------------------------------------------------
# GUIDE 3: Linux VMs (install-agent.sh) & Ultra-Legacy POSIX Probe
# ------------------------------------------------------------------
echo ""
echo "==> [Guide 3/7] Linux VMs (install-agent.sh) & Ultra-Legacy POSIX Probe"

# 3A. Clean Ubuntu 24.04 box running install-agent.sh (cron mode) and reporting live to karon-gv-server
docker run --rm --network "$NET_NAME" -v "$ROOT_DIR/scripts/install-agent.sh:/tmp/install-agent.sh:ro" \
  ubuntu:24.04 bash -c '
    apt-get update -qq >/dev/null && apt-get install -y -qq curl ca-certificates >/dev/null 2>&1
    KARON_MODE=cron \
    KARON_SERVER_URL="http://karon-gv-server:8080" \
    KARON_APP_NAME="clean-ubuntu-guide-box" \
    KARON_ENV="prod" \
    KARON_TEAM="linux-ops" \
    sh /tmp/install-agent.sh
    test -x /usr/local/bin/karon-agent
    test -f /etc/karon/agent.yaml
    test -f /etc/cron.d/karon-agent
  ' >/dev/null 2>"$TMP_DIR/g3-ubuntu.err"

curl -fsS "http://127.0.0.1:18091/api/v1/apps" | grep -q "clean-ubuntu-guide-box" \
  || fail "clean-ubuntu-guide-box not found in server /api/v1/apps after install-agent.sh"
pass "3A. Clean Ubuntu 24.04 box: install-agent.sh (cron mode) installed binary & reported live snapshot"

# 3B. Clean minimal Alpine /bin/sh running karon-legacy-probe.sh (zero Go, zero bash) piped to karon-gv-server
docker run --rm --network "$NET_NAME" -v "$ROOT_DIR/scripts/karon-legacy-probe.sh:/tmp/probe.sh:ro" \
  alpine:3.21 sh -c '
    apk add --no-cache curl >/dev/null 2>&1
    KARON_APP_NAME="legacy-posix-guide-box" KARON_ENV="prod" sh /tmp/probe.sh --dry-run \
      | curl -fsSL -X POST -H "Content-Type: application/json" --data-binary @- \
        "http://karon-gv-server:8080/api/v1/snapshots" >/dev/null
  '
curl -fsS "http://127.0.0.1:18091/api/v1/apps" | grep -q "legacy-posix-guide-box" \
  || fail "legacy-posix-guide-box not found in server /api/v1/apps after POSIX probe"
pass "3B. Clean POSIX /bin/sh container: karon-legacy-probe.sh piped valid snapshot into karon-server"

# ------------------------------------------------------------------
# GUIDE 4: Windows Server, IIS & PowerShell Installer
# ------------------------------------------------------------------
echo ""
echo "==> [Guide 4/7] Windows Server, IIS & .NET Release Artifacts"

curl -fsSL -o "$TMP_DIR/karon-agent.exe" \
  "https://github.com/aterreno/karon/releases/latest/download/karon-agent-windows-amd64.exe"
MAGIC="$(head -c 2 "$TMP_DIR/karon-agent.exe")"
[ "$MAGIC" = "MZ" ] || fail "Windows binary missing MZ PE header"
curl -fsS "https://raw.githubusercontent.com/aterreno/karon/main/scripts/install-agent.ps1" \
  | grep -q "KaronDiscoveryAgent" || fail "install-agent.ps1 missing KaronDiscoveryAgent task"
pass "4A. Windows static PE binary (MZ header) & install-agent.ps1 verified live from GitHub"

# ------------------------------------------------------------------
# GUIDE 5 & 6: Cloud Serverless, VMware, AIX, IBM Z & z/OSMF
# ------------------------------------------------------------------
echo ""
echo "==> [Guide 5 & 6/7] Cloud Serverless, VMware, AIX, IBM Z & z/OSMF"

# 5A/6A. Verify EVERY documented CLI flag exists on karon-agent --help
HELP_OUT="$("$TMP_DIR/karon-agent-local" --help 2>&1 || true)"
for fl in aws-lambda-only aws-region gcp-only gcp-project gcp-region azure-only azure-subscription \
          vcenter-only vcenter-url vcenter-user vcenter-password vcenter-insecure \
          zosmf-only zosmf-url zosmf-user zosmf-password zosmf-insecure dry-run once; do
  printf '%s' "$HELP_OUT" | grep -q -- "-${fl}" || fail "CLI flag --${fl} missing from karon-agent --help"
done
pass "5A/6A. All 19 documented cloud/VMware/mainframe CLI flags verified present in karon-agent"

# 6B. Verify ALL cross-platform GitHub Release binaries + Cosign checksum bundle
for asset in karon-agent-linux-amd64 karon-agent-linux-arm64 karon-agent-linux-s390x \
             karon-agent-linux-ppc64le karon-agent-aix-ppc64 karon-agent-darwin-arm64 \
             karon-agent-windows-amd64.exe karon-server-linux-amd64 \
             checksums.txt checksums.txt.sigstore.json; do
  curl -fsSIL "https://github.com/aterreno/karon/releases/latest/download/${asset}" >/dev/null \
    || fail "Release asset missing: ${asset}"
done

if [ "${SKIP_COSIGN:-0}" != "1" ]; then
  curl -fsSL -o "$TMP_DIR/checksums.txt" "https://github.com/aterreno/karon/releases/latest/download/checksums.txt"
  curl -fsSL -o "$TMP_DIR/checksums.txt.sigstore.json" "https://github.com/aterreno/karon/releases/latest/download/checksums.txt.sigstore.json"
  docker run --rm -v "$TMP_DIR:/work:ro" ghcr.io/sigstore/cosign/cosign:v2.4.1 verify-blob \
    --bundle /work/checksums.txt.sigstore.json \
    --certificate-identity-regexp='https://github\.com/aterreno/karon/.*' \
    --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
    /work/checksums.txt >/dev/null 2>&1 || fail "Cosign verify-blob failed for release checksums.txt"
  pass "6B. All 10 GitHub Release assets reachable & checksums.txt Cosign bundle cryptographically verified"
else
  pass "6B. All 10 GitHub Release assets verified reachable"
fi

# 6C. Live agentless z/OSMF command verification against local Python z/OSMF simulator
if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT_DIR/testenv/mainframe-lab/zosmf-sim.py" ]; then
  ZOSMF_PORT=19443 python3 "$ROOT_DIR/testenv/mainframe-lab/zosmf-sim.py" >"$TMP_DIR/zosmf.log" 2>&1 &
  PIDS+=($!)
  sleep 1
  "$TMP_DIR/karon-agent-local" --zosmf-only \
    --zosmf-url="http://127.0.0.1:19443" \
    --zosmf-user="KARONRO" --zosmf-password="secret" \
    --app="core-ledger-cics" --env="prod" --once --dry-run > "$TMP_DIR/g6-zosmf.json" 2>"$TMP_DIR/g6-zosmf.err"
  node -e '
    const fs = require("fs");
    const snap = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (snap.host.platform !== "ibm-zos") throw new Error("expected ibm-zos, got " + snap.host.platform);
    if (!snap.processes || snap.processes.length === 0) throw new Error("expected z/OS CICS/COBOL jobs");
  ' "$TMP_DIR/g6-zosmf.json"
  pass "6C. Live --zosmf-only --zosmf-user/--zosmf-password dry-run verified against z/OSMF simulator"
fi

# ------------------------------------------------------------------
# GUIDE 7: Production Ops — PostgreSQL 16 HA, Google SSO & All API Recipes
# ------------------------------------------------------------------
echo ""
echo "==> [Guide 7/7] Production Ops: PostgreSQL 16, Google SSO, Metrics & Compliance APIs"

# 7A. Clean PostgreSQL 16 + GHCR karon-server + Bearer Ingest Auth
PG_BOX="karon-gv-pg-$$"
SRV_PG="karon-gv-server-pg-$$"
CONTAINERS+=("$PG_BOX" "$SRV_PG")

docker run -d --name "$PG_BOX" --network "$NET_NAME" --network-alias karon-gv-pg \
  -e POSTGRES_USER=karon -e POSTGRES_PASSWORD=karonpass -e POSTGRES_DB=karon \
  postgres:16-alpine >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$PG_BOX" pg_isready -U karon >/dev/null 2>&1; then break; fi
  sleep 0.5
done

docker run -d --name "$SRV_PG" --network "$NET_NAME" \
  -p 18092:8080 \
  -e KARON_DB="postgres://karon:karonpass@karon-gv-pg:5432/karon?sslmode=disable" \
  -e KARON_SEED_DEMO=true \
  -e KARON_ENABLE_GRYPE=false \
  -e KARON_API_KEY="guide-secret-token" \
  ghcr.io/aterreno/karon-server:latest >/dev/null

wait_http "http://127.0.0.1:18092/healthz" || fail "Postgres-backed karon-server failed to start"

# 7B. Execute EVERY curl recipe from Guide 7 against the live Postgres-backed server
curl -fsS "http://127.0.0.1:18092/metrics" | grep -q "^karon_tls_certs_expired_total" || fail "/metrics missing TLS gauge"
curl -fsS "http://127.0.0.1:18092/api/v1/compliance?framework=dora" > "$TMP_DIR/g7-dora.json"
curl -fsS "http://127.0.0.1:18092/api/v1/compliance?framework=pci-dss" > "$TMP_DIR/g7-pci.json"
curl -fsS "http://127.0.0.1:18092/api/v1/vulnerabilities?severity=EXPLOITABLE" > "$TMP_DIR/g7-expl.json"
curl -fsS "http://127.0.0.1:18092/api/v1/apps/warehouse-erp-legacy::prod/remediation" > "$TMP_DIR/g7-rem.json"
curl -fsS "http://127.0.0.1:18092/api/v1/export/inventory.csv" | head -n 1 | grep -q "CISA KEV CVEs" || fail "CSV header invalid"

node -e '
  const fs = require("fs");
  const dora = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const pci = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
  const expl = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
  const rem = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));
  if (!dora.sha256_digest || dora.controls.length < 4) throw new Error("invalid DORA pack");
  if (!pci.sha256_digest || pci.controls.length < 4) throw new Error("invalid PCI-DSS pack");
  if (!Array.isArray(expl) || expl.length === 0) throw new Error("expected exploitable CVEs");
  if (!rem.markdown_report || rem.risk_score <= 0) throw new Error("invalid remediation brief");
' "$TMP_DIR/g7-dora.json" "$TMP_DIR/g7-pci.json" "$TMP_DIR/g7-expl.json" "$TMP_DIR/g7-rem.json"

UNAUTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:18092/api/v1/snapshots)"
[ "$UNAUTH_CODE" = "401" ] || fail "Expected 401 for unauthenticated ingest, got $UNAUTH_CODE"
pass "7A/7B. Clean Postgres 16 + karon-server: /metrics, DORA, PCI-DSS, EXPLOITABLE, Remediation, CSV & 401 Bearer guard all verified"

# 7C. Clean Google SSO gate verification
SRV_SSO="karon-gv-server-sso-$$"
CONTAINERS+=("$SRV_SSO")
docker run -d --name "$SRV_SSO" --network "$NET_NAME" \
  -p 18093:8080 \
  -e KARON_ENABLE_GRYPE=false \
  -e KARON_GOOGLE_CLIENT_ID="test-client.apps.googleusercontent.com" \
  -e KARON_GOOGLE_CLIENT_SECRET="test-secret" \
  -e KARON_GOOGLE_ALLOWED_DOMAINS="example.org" \
  -e KARON_SESSION_SECRET="0123456789abcdef0123456789abcdef" \
  ghcr.io/aterreno/karon-server:latest >/dev/null

wait_http "http://127.0.0.1:18093/healthz" || fail "Google SSO karon-server failed to start"
curl -fsS "http://127.0.0.1:18093/api/v1/auth/me" | grep -q '"sso_enabled":true' || fail "SSO not active on /api/v1/auth/me"
SSO_GUARD="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18093/api/v1/apps)"
[ "$SSO_GUARD" = "401" ] || fail "Expected 401 on /api/v1/apps when Google SSO enabled, got $SSO_GUARD"
pass "7C. Clean Google SSO server: /api/v1/auth/me reports sso_enabled=true & /api/v1/apps enforces 401"

echo ""
echo "=================================================================="
echo " ALL ${PASSED} CLEAN-BOX GUIDE VERIFICATIONS PASSED (0 FAILED)!"
echo "=================================================================="
