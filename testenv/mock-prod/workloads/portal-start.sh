#!/bin/sh
set -eu

WEB_DIR="/var/www/partner-portal"
mkdir -p "$WEB_DIR/assets" "$WEB_DIR/certs" /etc/nginx/conf.d

# 1. Static frontend SPA assets with real vulnerable frontend library banners + CDN tags
cat > "$WEB_DIR/assets/jquery-3.4.1.min.js" <<'EOF'
/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */
window.jQuery = { fn: { jquery: "3.4.1" } };
EOF

cat > "$WEB_DIR/assets/handlebars-4.5.3.min.js" <<'EOF'
/*! handlebars v4.5.3 - MIT License */
window.Handlebars = { VERSION: "4.5.3" };
EOF

cat > "$WEB_DIR/index.html" <<'EOF'
<!doctype html>
<html>
<head>
  <title>Partner Portal SPA (Mock Prod)</title>
  <script src="/assets/jquery-3.4.1.min.js"></script>
  <script src="/assets/handlebars-4.5.3.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script>
</head>
<body>
  <h1>Partner Portal SPA</h1>
</body>
</html>
EOF

# Backdate portal files to 2022 so legacy age shows up accurately
touch -t 202203101000 "$WEB_DIR/index.html" "$WEB_DIR/assets/jquery-3.4.1.min.js" "$WEB_DIR/assets/handlebars-4.5.3.min.js"

# Place the 7-day expiring certificate inside served certs/ for passive PEM discovery
cp /pki/portal-expiring.crt "$WEB_DIR/certs/checkout-edge-expiring.pem"

# Configure Nginx on :80 (plain HTTP hardening check) AND :8443 (real EXPIRED TLS certificate!)
cat > /etc/nginx/conf.d/default.conf <<'EOF'
server {
    listen 80;
    server_name _;
    root /var/www/partner-portal;
    index index.html;
}

server {
    listen 8443 ssl;
    server_name partner-portal.mock.internal;
    root /var/www/partner-portal;
    index index.html;

    ssl_certificate     /pki/portal-expired.crt;
    ssl_certificate_key /pki/portal-expired.key;
}
EOF

exec nginx -g "daemon off;"
