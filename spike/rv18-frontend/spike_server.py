"""RV18 spike scaffolding only - not part of the shipped dashboard.

Serves the two candidate static clients on one origin so neither has to solve
CORS to call the real RV14 JSON API, and proxies /api/* to the real
`python -m analysis serve` process. Throwaway: exists to take the RV18
measurements, not to ship.
"""
import http.server
import socketserver
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
UPSTREAM = "http://127.0.0.1:8877"


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def do_GET(self):
        if self.path.startswith("/api/"):
            self._proxy()
            return
        super().do_GET()

    def _proxy(self):
        upstream_path = self.path[len("/api"):]
        try:
            with urllib.request.urlopen(f"{UPSTREAM}{upstream_path}", timeout=10) as resp:
                body = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except Exception as exc:  # spike scaffolding - report and move on
            self.send_response(502)
            self.end_headers()
            self.wfile.write(str(exc).encode())

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8878
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        httpd.serve_forever()
