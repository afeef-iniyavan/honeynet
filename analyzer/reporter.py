"""
Report Generator - Creates structured threat intelligence reports
and IOC (Indicators of Compromise) exports from attacker profiles.
"""

import json
import os
from datetime import datetime
from collections import defaultdict
from analyzer.profiler import AttackerProfiler

REPORTS_DIR = "reports"


class ReportGenerator:
    def __init__(self, profiler: AttackerProfiler):
        self.profiler = profiler
        os.makedirs(REPORTS_DIR, exist_ok=True)

    def generate_ioc_report(self) -> dict:
        """Generates an IOC list: IPs, credentials, commands, fingerprints."""
        profiles = self.profiler.get_all_profiles()
        iocs = {
            "generated_at": datetime.utcnow().isoformat(),
            "malicious_ips": [],
            "credential_pairs": [],
            "pubkey_fingerprints": [],
            "observed_commands": [],
            "web_scan_paths": [],
        }

        cred_set = set()
        cmd_set = set()
        path_set = set()

        for p in profiles:
            if p["risk_score"] >= 30:
                iocs["malicious_ips"].append({
                    "ip": p["ip"],
                    "risk_score": p["risk_score"],
                    "tags": p["tags"],
                    "country": p.get("geo", {}).get("country", "Unknown"),
                    "asn": p.get("geo", {}).get("asn", ""),
                })
            for c in p.get("credentials", []):
                pair = f'{c["username"]}:{c["password"]}'
                if pair not in cred_set:
                    cred_set.add(pair)
                    iocs["credential_pairs"].append({"username": c["username"], "password": c["password"]})
            for k in p.get("pubkeys", []):
                iocs["pubkey_fingerprints"].append(k["fingerprint"])
            for c in p.get("commands", []):
                if c["cmd"] not in cmd_set:
                    cmd_set.add(c["cmd"])
                    iocs["observed_commands"].append(c["cmd"])
            for path in p.get("sensitive_hits", []):
                if path not in path_set:
                    path_set.add(path)
                    iocs["web_scan_paths"].append(path)

        path = os.path.join(REPORTS_DIR, f"ioc_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json")
        with open(path, "w") as f:
            json.dump(iocs, f, indent=2)
        print(f"[+] IOC report saved: {path}")
        return iocs

    def generate_summary_report(self) -> dict:
        """High-level threat summary with stats and top attackers."""
        stats = self.profiler.get_stats()
        top_attackers = self.profiler.get_top_attackers(10)

        report = {
            "generated_at": datetime.utcnow().isoformat(),
            "summary": stats,
            "top_attackers": top_attackers,
            "attack_timeline": self._build_timeline(),
        }

        path = os.path.join(REPORTS_DIR, f"summary_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json")
        with open(path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Summary report saved: {path}")
        return report

    def _build_timeline(self) -> list:
        """Builds a chronological list of significant events."""
        events = []
        for p in self.profiler.get_all_profiles():
            for c in p.get("credentials", []):
                events.append({"timestamp": c["timestamp"], "type": "auth_attempt", "ip": p["ip"],
                                "detail": f'{c["username"]}:{c["password"]}'})
            for cmd in p.get("commands", []):
                events.append({"timestamp": cmd["timestamp"], "type": "command", "ip": p["ip"],
                                "detail": cmd["cmd"]})
        events.sort(key=lambda e: e["timestamp"])
        return events[-100:]  # last 100 events

    def export_blocklist(self) -> list:
        """Exports high-risk IPs as a plain text blocklist (for iptables/firewall)."""
        profiles = self.profiler.get_all_profiles()
        high_risk = [p["ip"] for p in profiles if p["risk_score"] >= 60]
        path = os.path.join(REPORTS_DIR, "blocklist.txt")
        with open(path, "w") as f:
            f.write("\n".join(high_risk))
        print(f"[+] Blocklist saved: {path} ({len(high_risk)} IPs)")
        return high_risk


if __name__ == "__main__":
    profiler = AttackerProfiler()
    gen = ReportGenerator(profiler)
    gen.generate_summary_report()
    gen.generate_ioc_report()
    gen.export_blocklist()
