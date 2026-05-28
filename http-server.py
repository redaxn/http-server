#!/usr/bin/env python3
"""
Minimal HTTP server for XSS PoC or authorized pentest engagements.
Returns a bare 200 OK to every request; logs full request details server-side.

Usage: python http-server.py [port]   (default 8000)
"""

import sys
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


class Handler(BaseHTTPRequestHandler):

    def _ok(self):
        # Bare success response, no body content of interest to the client.
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        # Permissive CORS so beacons/fetch from the tested origin succeed.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(b"OK")

    def _log(self, method):
        ts = datetime.datetime.now().isoformat()
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""

        sep = "=" * 60
        lines = [
            "",
            sep,
            f"[{ts}] {method} {self.path}",
            f"From: {self.client_address[0]}:{self.client_address[1]}",
            f"Path: {parsed.path}",
        ]
        if parsed.query:
            lines.append(f"Query: {parse_qs(parsed.query)}")
        lines.append("Headers:")
        for k, v in self.headers.items():
            lines.append(f"  {k}: {v}")
        if body:
            lines.append("Body:")
            lines.append(f"  {body}")
        lines.append(sep)
        sys.stderr.write("\n".join(lines) + "\n")
        sys.stderr.flush()

    def do_GET(self):
        self._log("GET")
        self._ok()

    def do_POST(self):
        self._log("POST")
        self._ok()

    def do_OPTIONS(self):
        # Handle CORS preflight without logging noise as a hit.
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.end_headers()

    # Silence the default one-line access log; we do our own.
    def log_message(self, *args):
        pass


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"Collector listening on http://0.0.0.0:{port}  (Ctrl+C to stop)\n")
    sys.stderr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.stderr.write("\nShutting down.\n")
        srv.shutdown()


if __name__ == "__main__":
    main()
