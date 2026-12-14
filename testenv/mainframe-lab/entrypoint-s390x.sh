#!/bin/sh
set -eu

echo "[ibm-z-lab] Booting real $(uname -m) Linux on IBM Z workload..."
python3 /opt/zlinux-inventory-svc/server.py &
sleep 1

echo "[ibm-z-lab] Starting real karon-agent ($(uname -m) static ELF binary)..."
exec /usr/local/bin/karon-agent --interval=30s
