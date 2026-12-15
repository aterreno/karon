#!/bin/sh
set -eu

APP_DIR="/opt/checkout-api"
mkdir -p "$APP_DIR/node_modules/agpl-pdf-renderer" "$APP_DIR/.git/refs/heads"

cat > "$APP_DIR/package.json" <<'EOF'
{
  "name": "checkout-api",
  "version": "2.14.0",
  "repository": {
    "type": "git",
    "url": "https://github.com/acme-enterprise/checkout-api.git"
  },
  "dependencies": {
    "express": "4.17.1",
    "lodash": "4.17.20",
    "axios": "1.5.1",
    "agpl-pdf-renderer": "2.4.0"
  }
}
EOF

cat > "$APP_DIR/package-lock.json" <<'EOF'
{
  "name": "checkout-api",
  "version": "2.14.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "checkout-api",
      "version": "2.14.0",
      "license": "Apache-2.0",
      "dependencies": {
        "express": "4.17.1",
        "lodash": "4.17.20",
        "axios": "1.5.1",
        "agpl-pdf-renderer": "2.4.0"
      }
    },
    "node_modules/express": {
      "version": "4.17.1",
      "license": "MIT"
    },
    "node_modules/lodash": {
      "version": "4.17.20",
      "license": "MIT"
    },
    "node_modules/axios": {
      "version": "1.5.1",
      "license": "MIT"
    },
    "node_modules/agpl-pdf-renderer": {
      "version": "2.4.0",
      "license": "AGPL-3.0-only"
    }
  }
}
EOF

cat > "$APP_DIR/node_modules/agpl-pdf-renderer/package.json" <<'EOF'
{
  "name": "agpl-pdf-renderer",
  "version": "2.4.0",
  "license": "AGPL-3.0-only",
  "description": "Mock high-risk copyleft PDF dependency for Karon License Governance lab"
}
EOF

# Realistic Git metadata for Code-to-Prod Provenance discovery
cat > "$APP_DIR/.git/config" <<'EOF'
[core]
	repositoryformatversion = 0
[remote "origin"]
	url = https://github.com/acme-enterprise/checkout-api.git
EOF
echo "ref: refs/heads/main" > "$APP_DIR/.git/HEAD"
echo "9a4f81c2e7b04411aa99bb88cc77dd66ee55ff44" > "$APP_DIR/.git/refs/heads/main"

cat > "$APP_DIR/server.js" <<'EOF'
const http = require('http');
const net = require('net');

// Maintain live persistent outbound TCP sockets so Karon passively maps real topology & attack paths
function keepAliveSocket(label, host, port) {
  function connect() {
    const sock = net.createConnection({ host, port }, () => {
      console.log(`[checkout-api] live TCP peer connected -> ${label} (${host}:${port})`);
      if (port === 6379) {
        // Keep Redis session alive via periodic PING
        sock._ping = setInterval(() => {
          if (!sock.destroyed) sock.write('*1\r\n$4\r\nPING\r\n');
        }, 15000);
      }
    });
    sock.setKeepAlive(true, 10000);
    sock.on('data', () => {});
    sock.on('error', () => {});
    sock.on('close', () => {
      if (sock._ping) clearInterval(sock._ping);
      setTimeout(connect, 3000);
    });
  }
  connect();
}

keepAliveSocket('prod-postgres', 'prod-postgres', 5432);
keepAliveSocket('prod-redis', 'prod-redis', 6379);
keepAliveSocket('prod-erp-legacy', 'prod-erp-legacy', 8081);

const srv = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ service: 'checkout-api', status: 'ok', runtime: process.version }));
});

srv.listen(3000, '0.0.0.0', () => {
  console.log(`[checkout-api] serving /opt/checkout-api on 0.0.0.0:3000 (Node ${process.version})`);
});
EOF

cd "$APP_DIR"
exec node /opt/checkout-api/server.js
