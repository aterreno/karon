#!/bin/sh
set -eu

ERP_DIR="/opt/tomcat-erp/webapps"
SHADOW_DIR="/var/www/promo-2020"
mkdir -p "$ERP_DIR" "$SHADOW_DIR"

# 1. Legacy ERP served directory with genuine CISA KEV Maven + Python dependencies + backdated 2021 timestamp
cat > "$ERP_DIR/pom.xml" <<'EOF'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme.supplychain</groupId>
  <artifactId>warehouse-erp-legacy</artifactId>
  <version>1.4.2</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>5.3.17</version>
    </dependency>
    <dependency>
      <groupId>com.itextpdf</groupId>
      <artifactId>itextpdf</artifactId>
      <version>5.5.13.3</version>
    </dependency>
  </dependencies>
</project>
EOF

cat > "$ERP_DIR/requirements.txt" <<'EOF'
cryptography==41.0.4
Jinja2==3.1.2
EOF

cat > "$ERP_DIR/app.py" <<'EOF'
import http.server
import socket
import socketserver
import threading
import time

# 1. Keep persistent outbound TCP connections to prod-postgres:5432 & prod-redis:6379 for genuine Attack-Path Graph
def keep_pg_socket():
    while True:
        try:
            s = socket.create_connection(("prod-postgres", 5432), timeout=5)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            print("[warehouse-erp-legacy] live TCP peer connected -> prod-postgres:5432", flush=True)
            # Block until peer closes (e.g. Postgres auth timeout), then immediately reconnect
            while s.recv(16):
                pass
            s.close()
        except Exception:
            pass
        time.sleep(0.5)

def keep_redis_socket():
    while True:
        try:
            s = socket.create_connection(("prod-redis", 6379), timeout=5)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            print("[warehouse-erp-legacy] live TCP peer connected -> prod-redis:6379", flush=True)
            while True:
                s.sendall(b"*1\r\n$4\r\nPING\r\n")
                if not s.recv(64):
                    break
                time.sleep(15)
            s.close()
        except Exception:
            pass
        time.sleep(2)

# 2. Expose a mock debug listener on 0.0.0.0:5005 to exercise Karon Runtime Hardening (debug-port-exposed)
def debug_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 5005))
    srv.listen(5)
    while True:
        try:
            conn, _ = srv.accept()
            conn.close()
        except Exception:
            time.sleep(1)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"service":"warehouse-erp-legacy","status":"ok"}')
    def log_message(self, fmt, *args):
        pass

threading.Thread(target=keep_pg_socket, daemon=True).start()
threading.Thread(target=keep_redis_socket, daemon=True).start()
threading.Thread(target=debug_listener, daemon=True).start()

with socketserver.TCPServer(("0.0.0.0", 8081), Handler) as httpd:
    print("[warehouse-erp-legacy] serving /opt/tomcat-erp/webapps on 0.0.0.0:8081 + debug :5005", flush=True)
    httpd.serve_forever()
EOF

# Backdate deployed artifact timestamps to June 2021 so Karon Legacy Deployment Age (>4 yrs) triggers genuinely
touch -t 202106150900 "$ERP_DIR" "$ERP_DIR/pom.xml" "$ERP_DIR/requirements.txt" "$ERP_DIR/app.py"

# 2. Unmapped Shadow IT workload running on the same host (outside agent-erp.yaml app_mappings)
cat > "$SHADOW_DIR/promo.py" <<'EOF'
import http.server
import socketserver

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"legacy promo campaign 2020")
    def log_message(self, fmt, *args):
        pass

with socketserver.TCPServer(("0.0.0.0", 8099), Handler) as httpd:
    print("[shadow-promo-2020] serving /var/www/promo-2020 on 0.0.0.0:8099", flush=True)
    httpd.serve_forever()
EOF
touch -t 202011201200 "$SHADOW_DIR" "$SHADOW_DIR/promo.py"

# Start unmapped Shadow IT service in background
(cd "$SHADOW_DIR" && python3 /var/www/promo-2020/promo.py) &

# Start primary legacy ERP service as root with exposed JDWP debug flag + dummy CLI secret (redacted on-host by Karon!)
cd "$ERP_DIR"
exec python3 /opt/tomcat-erp/webapps/app.py \
  -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005 \
  --api-key=mock_prod_secret_987654
