import http.server
import json
import os
import signal
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"service": "demo-python-svc", "python": sys.version.split()[0]}).encode())

    def log_message(self, format, *args):
        pass


def main():
    port = int(os.environ.get("PORT", "19002"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)

    def shutdown(signum, frame):
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"[demo-python-svc] listening on 127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
