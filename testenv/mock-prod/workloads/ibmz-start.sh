#!/bin/sh
set -eu

echo "[ibm-z-mock-prod] Booting REAL compiled $(uname -m) COBOL daemon (/opt/zlinux-ledger-cobol/ledger-daemon)..."
cd /opt/zlinux-ledger-cobol
/opt/zlinux-ledger-cobol/ledger-daemon &
sleep 1

echo "[ibm-z-mock-prod] Starting native $(uname -m) karon-agent with mTLS (CN=agent-ibmz-s390x)..."
exec /usr/local/bin/karon-agent \
  --server="https://karon-server:8443" \
  --app="zlinux-ledger-cobol" \
  --env="prod" \
  --team="core-mainframe" \
  --interval=30s
