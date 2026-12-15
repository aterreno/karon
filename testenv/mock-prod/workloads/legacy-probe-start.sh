#!/bin/sh
set -eu

# Runs Karon's zero-dependency POSIX probe (scripts/karon-legacy-probe.sh) on a real Debian/dpkg OS
# (the exact probe used on Linux Kernel 2.6 SLES 10 / RHEL 5/6 & IBM AIX 7.1) and submits over mTLS!
echo "[legacy-posix-probe] Starting periodic POSIX legacy probe loop (Debian/dpkg -> mTLS karon-server:8443)..."

# Spawn a lightweight dummy workload so the POSIX probe discovers a live process too
python3 -m http.server 8095 --directory /tmp >/dev/null 2>&1 &

while true; do
  KARON_APP_NAME="legacy-posix-payroll" \
  KARON_ENV="prod" \
  KARON_TEAM="legacy-ops" \
  KARON_BUSINESS_UNIT="Core Operations" \
  KARON_CRITICALITY="tier-2" \
  sh /scripts/karon-legacy-probe.sh --dry-run > /tmp/probe-snapshot.json

  python3 - <<'PYEOF'
import ssl, urllib.request
ctx = ssl.create_default_context(cafile="/pki/ca.crt")
ctx.load_cert_chain(certfile="/pki/agent-legacy-probe.crt", keyfile="/pki/agent-legacy-probe.key")
with open("/tmp/probe-snapshot.json", "rb") as f:
    data = f.read()
req = urllib.request.Request(
    "https://karon-server:8443/api/v1/snapshots",
    data=data,
    headers={"Content-Type": "application/json"},
    method="POST",
)
try:
    with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
        print(f"[legacy-posix-probe] submitted POSIX snapshot via mTLS: HTTP {resp.status}", flush=True)
except Exception as e:
    print(f"[legacy-posix-probe] submit warning: {e}", flush=True)
PYEOF
  sleep 30
done
