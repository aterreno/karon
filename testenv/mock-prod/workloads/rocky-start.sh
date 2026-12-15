#!/bin/sh
set -eu

APP_DIR="/opt/billing-rpm-svc"
mkdir -p "$APP_DIR"

# Polyglot lockfiles (Rust Cargo.lock + PHP composer.lock + Ruby Gemfile.lock) on a real RHEL-compatible RPM OS!
cat > "$APP_DIR/Cargo.lock" <<'EOF'
version = 3

[[package]]
name = "axum"
version = "0.7.5"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "openssl"
version = "0.10.55"
source = "registry+https://github.com/rust-lang/crates.io-index"
EOF

cat > "$APP_DIR/composer.lock" <<'EOF'
{
  "packages": [
    {
      "name": "symfony/http-foundation",
      "version": "v5.4.20",
      "license": ["MIT"]
    }
  ]
}
EOF

cat > "$APP_DIR/Gemfile.lock" <<'EOF'
GEM
  remote: https://rubygems.org/
  specs:
    rails (6.1.7)
    puma (5.6.5)

PLATFORMS
  ruby
EOF

cat > "$APP_DIR/billing.py" <<'EOF'
import http.server
import socketserver

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"service":"billing-rpm-service","os":"rocky-8-rpm"}')
    def log_message(self, fmt, *args):
        pass

with socketserver.TCPServer(("0.0.0.0", 8085), Handler) as httpd:
    print("[billing-rpm-service] serving /opt/billing-rpm-svc on Rocky Linux 8 (RPM) :8085", flush=True)
    httpd.serve_forever()
EOF

# Backdate to 2023
touch -t 202302101000 "$APP_DIR/billing.py" "$APP_DIR/Cargo.lock" "$APP_DIR/composer.lock" "$APP_DIR/Gemfile.lock"

# Rocky Linux 8 / RHEL 8 ships /usr/libexec/platform-python (Python 3.6 EOL) natively
PY_BIN="/usr/libexec/platform-python"
if command -v python3 >/dev/null 2>&1; then
  PY_BIN="$(command -v python3)"
else
  ln -sf "$PY_BIN" /usr/local/bin/python3
  PY_BIN="/usr/local/bin/python3"
fi

cd "$APP_DIR"
"$PY_BIN" /opt/billing-rpm-svc/billing.py &
sleep 1

echo "[billing-rpm-service] Starting native karon-agent inside Rocky Linux 8 (real RPM DB + mTLS CN=agent-rocky-rpm)..."
exec /usr/local/bin/karon-agent --config=/etc/karon/agent.yaml
