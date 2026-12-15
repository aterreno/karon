#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${KARON_MOCK_URL:-http://127.0.0.1:8080}"
COMPOSE_FILE="$(cd "$(dirname "$0")" && pwd)/docker-compose.yml"

echo "==> [1/3] Injecting live production drift into running mock-prod containers..."
# 1. Spawn a brand-new unmapped Shadow IT service on prod-checkout-node
docker compose -f "$COMPOSE_FILE" exec -T prod-checkout-node sh -c '
mkdir -p /tmp/rogue-analytics
cat > /tmp/rogue-analytics/server.js << "EOF"
const http = require("http");
http.createServer((req, res) => { res.end("shadow analytics"); }).listen(9191, "0.0.0.0");
EOF
nohup node /tmp/rogue-analytics/server.js >/dev/null 2>&1 &
'

# 2. Upgrade lodash 4.17.20 -> 4.17.21 inside /opt/checkout-api/package-lock.json to simulate a live deploy/patch
docker compose -f "$COMPOSE_FILE" exec -T prod-checkout-node sh -c '
sed -i "s/4\.17\.20/4.17.21/g" /opt/checkout-api/package.json /opt/checkout-api/package-lock.json
'

echo "==> [2/3] Waiting 25s for agent-checkout mTLS sweep to detect live drift..."
sleep 25

echo "==> [3/3] Checking Change Timeline (GET /api/v1/changes)..."
curl -fsS "${BASE_URL}/api/v1/changes?limit=15" | node -e '
const fs = require("fs");
const events = JSON.parse(fs.readFileSync(0, "utf8"));
if (!Array.isArray(events) || events.length === 0) {
  console.error("FAIL: Expected live drift events in /api/v1/changes");
  process.exit(1);
}
console.log("PASS: Captured " + events.length + " live drift event(s):");
for (const e of events.slice(0, 6)) {
  console.log("  - [" + e.event_type + "] " + e.summary);
}
'
