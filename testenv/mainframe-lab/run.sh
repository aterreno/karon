#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

SERVER_URL="${KARON_SERVER_URL:-http://host.docker.internal:8080}"
NET_NAME="karon-mf-net"

if [ ! -f bin/karon-agent-linux-s390x ]; then
  echo "==> Building static IBM Z (linux/s390x) karon-agent binary..."
  CGO_ENABLED=0 GOOS=linux GOARCH=s390x go build -ldflags="-s -w" -o bin/karon-agent-linux-s390x ./cmd/karon-agent
fi

echo "==> Creating Docker network ${NET_NAME}..."
docker network inspect "$NET_NAME" >/dev/null 2>&1 || docker network create "$NET_NAME" >/dev/null

echo "==> Stopping any previous mainframe lab containers..."
docker rm -f karon-zosmf-sim karon-ibm-z-s390x >/dev/null 2>&1 || true

echo "==> Starting local IBM z/OSMF REST API emulator (karon-zosmf-sim)..."
docker run -d \
  --name karon-zosmf-sim \
  --network "$NET_NAME" \
  -v "${ROOT_DIR}/testenv/mainframe-lab/zosmf-sim.py:/app/zosmf-sim.py:ro" \
  python:3.11-alpine \
  python3 /app/zosmf-sim.py >/dev/null

echo "==> Building real linux/s390x IBM Z image via Docker QEMU emulation..."
docker build \
  --platform linux/s390x \
  --provenance=false \
  -t karon-ibm-z-lab:s390x \
  -f testenv/mainframe-lab/Dockerfile.s390x .

echo "==> Starting emulated IBM Z (s390x) host + live z/OSMF collector..."
docker run -d \
  --name karon-ibm-z-s390x \
  --hostname ibm-z-linuxone-emu \
  --platform linux/s390x \
  --network "$NET_NAME" \
  --add-host=host.docker.internal:host-gateway \
  -e KARON_SERVER_URL="${SERVER_URL}" \
  -e KARON_AGENT_ID="karon-ibm-z-linuxone-emu" \
  -e KARON_APP_NAME="zlinux-inventory-svc" \
  -e KARON_ENV="prod" \
  -e KARON_TEAM="mainframe-platform" \
  -e KARON_BUSINESS_UNIT="Core Operations" \
  -e KARON_PLATFORM="ibm-z" \
  -e KARON_ZOSMF_URL="http://karon-zosmf-sim:10443" \
  -e KARON_ZOSMF_APP_NAME="zos-billing-cics" \
  karon-ibm-z-lab:s390x >/dev/null

echo "==> Waiting for initial s390x + z/OSMF snapshots..."
sleep 6
docker logs karon-ibm-z-s390x | tail -n 15

echo ""
echo "IBM Z Mainframe Lab is live!"
echo "  - Real s390x host:   karon-ibm-z-s390x (arch=s390x, platform=ibm-z)"
echo "  - Emulated z/OS LPAR: LPAR-EMU-Z15.lab.internal via z/OSMF REST API (platform=ibm-zos)"
echo "  - Stop with:         make mainframe-lab-down"
