"""
HTTP Honeypot - Simulates a vulnerable web server to capture exploit attempts,
scanning patterns, and web-based attack vectors.
"""

import json
import logging
import os
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

from analyzer.profiler import AttackerProfiler
from analyzer.geoip import GeoIPLookup

log = logging.getLogger("http_honeypot")

# Common paths attackers probe
SENSITIVE_PATHS = {
    "/admin", "/wp-admin", "/wp-login.php", "/phpmyadmin",
    "/.env", "/config.php", "/backup.zip", "/shell.php",
    "/etc/passwd", "/../../../etc/passwd", "/cgi-bin/bash",
    "/.git/config", "/api/v1/users", "/console", "/actuator",
}

FAKE_RESPONSES = {
    "/": ("<html><body><h1>Welcome</h1><p>Default Apache page</p></body></html>", "text/html"),
    "/robots.txt": ("User-agent: *\nDisallow: /admin\nDisallow: /backup\nDisallow: /.env", "text/plain"),
    "/login": ("<html><body><form method='POST'><input name='user'/><input name='pass' type='password'/><button>Login</button></form></body></html>", "text/html"),
}


class HoneypotHTTPHandler(BaseHTTPRequestHandler):
    profiler: AttackerProfiler = None
    geo: GeoIPLookup = None

    def log_message(self, format, *args):
        pass  # suppress default logging

    def _get_ip(self) -> str:
        return self.client_address[0]

    def _record_request(self, method: str, body: bytes = b""):
        ip = self._get_ip()
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        headers = dict(self.headers)

        entry = {
            "method": method,
            "path": parsed.path,
            "query": params,
            "headers": headers,
            "body": body.decode("utf-8", errors="ignore"),
            "timestamp": datetime.utcnow().isoformat(),
        }

        is_sensitive = parsed.path in SENSITIVE_PATHS or any(
            indicator in self.path for indicator in ["../", "etc/passwd", "shell", ".env", "wp-", "phpmyadmin"]
        )

        log.info(f"HTTP {method} | IP: {ip} | Path: {self.path} | Sensitive: {is_sensitive}")

        geo_data = self.geo.lookup(ip) if self.geo else {}
        self.profiler.record_http_request(ip, entry, geo_data, is_sensitive)

    def _send_response(self, path: str, status: int = 200):
        content, content_type = FAKE_RESPONSES.get(path, ("<html><body><h1>404 Not Found</h1></body></html>", "text/html"))
        actual_status = 200 if path in FAKE_RESPONSES else 404
        self.send_response(actual_status)
        self.send_header("Content-Type", content_type)
        self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.end_headers()
        self.wfile.write(content.encode())

    def do_GET(self):
        self._record_request("GET")
        self._send_response(urlparse(self.path).path)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        self._record_request("POST", body)
        self._send_response(urlparse(self.path).path)

    def do_HEAD(self):
        self._record_request("HEAD")
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
        self.end_headers()


class HTTPHoneypot:
    def __init__(self, host: str = "0.0.0.0", port: int = 8080):
        self.host = host
        self.port = port
        self.profiler = AttackerProfiler()
        self.geo = GeoIPLookup()

    def start(self):
        HoneypotHTTPHandler.profiler = self.profiler
        HoneypotHTTPHandler.geo = self.geo
        server = HTTPServer((self.host, self.port), HoneypotHTTPHandler)
        log.info(f"🍯 HTTP Honeypot listening on {self.host}:{self.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            log.info("HTTP Honeypot shutting down.")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    h = HTTPHoneypot()
    h.start()
