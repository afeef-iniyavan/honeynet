"""
Dashboard API - Serves attacker profile data as a REST API
for consumption by the web dashboard.
"""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

from analyzer.profiler import AttackerProfiler
from analyzer.reporter import ReportGenerator


class DashboardAPIHandler(BaseHTTPRequestHandler):
    profiler: AttackerProfiler = None

    def log_message(self, format, *args):
        pass

    def _json_response(self, data, status=200):
        body = json.dumps(data, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/stats":
            self._json_response(self.profiler.get_stats())

        elif path == "/api/attackers":
            self._json_response(self.profiler.get_all_profiles())

        elif path == "/api/top":
            self._json_response(self.profiler.get_top_attackers())

        elif path.startswith("/api/attacker/"):
            ip = path.split("/api/attacker/")[-1]
            profile = self.profiler.get_profile(ip)
            if profile:
                self._json_response(profile)
            else:
                self._json_response({"error": "Not found"}, 404)

        elif path == "/api/report":
            gen = ReportGenerator(self.profiler)
            report = gen.generate_summary_report()
            self._json_response(report)

        elif path == "/api/ioc":
            gen = ReportGenerator(self.profiler)
            iocs = gen.generate_ioc_report()
            self._json_response(iocs)

        elif path == "/api/blocklist":
            gen = ReportGenerator(self.profiler)
            ips = gen.export_blocklist()
            self._json_response({"blocklist": ips, "count": len(ips)})

        else:
            self._json_response({"error": "Not found"}, 404)


class DashboardAPI:
    def __init__(self, host="0.0.0.0", port=5000, profiler: AttackerProfiler = None):
        self.host = host
        self.port = port
        self.profiler = profiler or AttackerProfiler()

    def start(self):
        DashboardAPIHandler.profiler = self.profiler
        server = HTTPServer((self.host, self.port), DashboardAPIHandler)
        print(f"[+] Dashboard API running at http://{self.host}:{self.port}")
        server.serve_forever()


if __name__ == "__main__":
    api = DashboardAPI()
    api.start()
