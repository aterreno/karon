#!/bin/sh
set -eu

echo "[ibm-z-lab] Booting REAL compiled $(uname -m) COBOL daemon (/opt/zlinux-ledger-cobol/ledger-daemon)..."
cd /opt/zlinux-ledger-cobol
/opt/zlinux-ledger-cobol/ledger-daemon &
sleep 1

echo "[ibm-z-lab] Starting real karon-agent ($(uname -m) static ELF binary)..."
exec /usr/local/bin/karon-agent --interval=30s
