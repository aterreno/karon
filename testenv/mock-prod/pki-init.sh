#!/bin/sh
set -eu

OUT="/pki"
if [ -f "$OUT/ca.crt" ] && [ -f "$OUT/server.crt" ] && [ -f "$OUT/portal-expired.crt" ] && [ -f "$OUT/portal-expiring.crt" ] && [ -f "$OUT/agent-enterprise-collector.crt" ] && [ -f "$OUT/agent-ibmz-s390x.crt" ]; then
  echo "[pki-init] Existing PKI certificates found in $OUT; skipping regeneration."
  exit 0
fi

rm -rf "$OUT/ca-db"
mkdir -p "$OUT" "$OUT/ca-db"
touch "$OUT/ca-db/index.txt"
echo "1000" > "$OUT/ca-db/serial"

# Clean minimal OpenSSL CA config supporting custom start/end dates for expired-cert simulation
cat > "$OUT/ca.cnf" <<'EOF'
[ca]
default_ca = CA_default

[CA_default]
dir               = /pki/ca-db
database          = $dir/index.txt
new_certs_dir     = /pki/ca-db
serial            = $dir/serial
certificate       = /pki/ca.crt
private_key       = /pki/ca.key
default_md        = sha256
policy            = policy_loose
copy_extensions   = copy

[policy_loose]
commonName = supplied

[req]
distinguished_name = dn
prompt = no

[dn]
CN = karon-mock-prod

[server_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:karon-server,DNS:localhost,IP:127.0.0.1

[client_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth

[portal_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:partner-portal.mock.internal,DNS:prod-portal-edge,DNS:localhost,IP:127.0.0.1
EOF

# 1. Corporate Root CA (ephemeral, generated fresh per mock-prod boot)
if [ ! -f "$OUT/ca.crt" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$OUT/ca.key" -out "$OUT/ca.crt" \
    -subj "/CN=Karon Mock-Prod Corporate Root CA" >/dev/null 2>&1
fi

# 2. karon-server TLS certificate
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$OUT/server.key" -out "$OUT/server.csr" \
  -subj "/CN=karon-server" >/dev/null 2>&1
openssl x509 -req -in "$OUT/server.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
  -out "$OUT/server.crt" -days 365 -sha256 -extfile "$OUT/ca.cnf" -extensions server_ext >/dev/null 2>&1

# 3. Per-host Agent mTLS client certificates (distinct CNs audited in Karon's SHA-256 SIEM log)
#    agent-legacy-probe intentionally uses a 14-day cert to test live mTLS expiry radar alerts!
for agent_cn in agent-checkout-prod agent-erp-legacy agent-portal-edge agent-rocky-rpm agent-legacy-probe agent-ibmz-s390x agent-enterprise-collector; do
  CERT_DAYS=365
  if [ "$agent_cn" = "agent-legacy-probe" ]; then
    CERT_DAYS=14
  fi
  openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$OUT/${agent_cn}.key" -out "$OUT/${agent_cn}.csr" \
    -subj "/CN=${agent_cn}" >/dev/null 2>&1
  openssl x509 -req -in "$OUT/${agent_cn}.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
    -out "$OUT/${agent_cn}.crt" -days "$CERT_DAYS" -sha256 -extfile "$OUT/ca.cnf" -extensions client_ext >/dev/null 2>&1
done

# 4. Genuine EXPIRED TLS certificate (expired 2024-06-01) for partner-portal-spa :8443
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$OUT/portal-expired.key" -out "$OUT/portal-expired.csr" \
  -subj "/CN=partner-portal.mock.internal" >/dev/null 2>&1
openssl ca -batch -config "$OUT/ca.cnf" -extensions portal_ext \
  -startdate 20230601000000Z -enddate 20240601000000Z \
  -in "$OUT/portal-expired.csr" -out "$OUT/portal-expired.crt" >/dev/null 2>&1

# 5. Genuine EXPIRING-SOON TLS certificate (expires in 7 days) for passive PEM scanning
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$OUT/portal-expiring.key" -out "$OUT/portal-expiring.csr" \
  -subj "/CN=checkout-edge.mock.internal" >/dev/null 2>&1
openssl x509 -req -in "$OUT/portal-expiring.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
  -out "$OUT/portal-expiring.crt" -days 7 -sha256 -extfile "$OUT/ca.cnf" -extensions portal_ext >/dev/null 2>&1

chmod 644 "$OUT"/*.crt "$OUT"/*.key
echo "[pki-init] Generated Corporate Root CA, server TLS cert, 3 mTLS agent certs, expired & 7-day expiring portal certs."
