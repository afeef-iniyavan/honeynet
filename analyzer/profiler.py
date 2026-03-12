"""
AttackerProfiler - Aggregates and analyzes all attacker activity into
structured profiles with risk scoring and IOC generation.
"""

import json
import os
import threading
from collections import defaultdict
from datetime import datetime
from typing import Any

PROFILES_PATH = "logs/profiles.json"
ACCEPT_THRESHOLD = 5  # accept login after N attempts for deeper session capture


class AttackerProfile:
    """Represents a single attacker's aggregated behavior."""

    def __init__(self, ip: str):
        self.ip = ip
        self.first_seen = datetime.utcnow().isoformat()
        self.last_seen = datetime.utcnow().isoformat()
        self.geo = {}
        self.connection_count = 0
        self.credentials: list[dict] = []       # {username, password, timestamp}
        self.pubkeys: list[dict] = []           # {username, fingerprint, timestamp}
        self.commands: list[dict] = []          # {cmd, timestamp}
        self.http_requests: list[dict] = []     # {method, path, headers, body, ...}
        self.sensitive_hits: list[str] = []     # paths that triggered sensitive detection
        self.risk_score: int = 0
        self.tags: list[str] = []

    def to_dict(self) -> dict:
        return self.__dict__.copy()

    def calculate_risk(self):
        score = 0
        score += min(self.connection_count * 2, 20)
        score += min(len(self.credentials) * 3, 30)
        score += min(len(self.commands) * 5, 25)
        score += min(len(self.sensitive_hits) * 4, 20)
        score += 5 if any(c["username"] == "root" for c in self.credentials) else 0
        self.risk_score = min(score, 100)

    def generate_tags(self):
        tags = set()
        usernames = {c["username"] for c in self.credentials}
        passwords = {c["password"] for c in self.credentials}

        if len(self.credentials) > 10:
            tags.add("brute-force")
        if "root" in usernames or "admin" in usernames:
            tags.add("targets-privileged-accounts")
        if any(p in passwords for p in ["123456", "password", "admin", "root", ""]):
            tags.add("default-credentials")
        if self.commands:
            cmds = " ".join(c["cmd"] for c in self.commands)
            if any(x in cmds for x in ["wget", "curl", "chmod", "bash -i", "/tmp"]):
                tags.add("post-exploit-activity")
            if any(x in cmds for x in ["cat /etc/passwd", "id", "whoami", "uname"]):
                tags.add("recon-commands")
        if self.sensitive_hits:
            tags.add("web-scanner")
        if self.pubkeys:
            tags.add("pubkey-spray")
        self.tags = list(tags)


class AttackerProfiler:
    """Thread-safe store for all attacker profiles."""

    def __init__(self):
        self._lock = threading.Lock()
        self._profiles: dict[str, AttackerProfile] = {}
        self._attempt_counts: dict[str, int] = defaultdict(int)
        self._load()

    def _load(self):
        if os.path.exists(PROFILES_PATH):
            try:
                with open(PROFILES_PATH) as f:
                    data = json.load(f)
                for ip, profile_data in data.items():
                    p = AttackerProfile(ip)
                    p.__dict__.update(profile_data)
                    self._profiles[ip] = p
            except Exception:
                pass

    def _save(self):
        os.makedirs("logs", exist_ok=True)
        with open(PROFILES_PATH, "w") as f:
            json.dump({ip: p.to_dict() for ip, p in self._profiles.items()}, f, indent=2)

    def _get_or_create(self, ip: str) -> AttackerProfile:
        if ip not in self._profiles:
            self._profiles[ip] = AttackerProfile(ip)
        self._profiles[ip].last_seen = datetime.utcnow().isoformat()
        return self._profiles[ip]

    def record_connection(self, ip: str, geo: dict):
        with self._lock:
            p = self._get_or_create(ip)
            p.connection_count += 1
            if not p.geo:
                p.geo = geo
            p.calculate_risk()
            p.generate_tags()
            self._save()

    def record_credential(self, ip: str, username: str, password: str):
        with self._lock:
            p = self._get_or_create(ip)
            self._attempt_counts[ip] += 1
            p.credentials.append({
                "username": username,
                "password": password,
                "timestamp": datetime.utcnow().isoformat()
            })
            p.calculate_risk()
            p.generate_tags()
            self._save()

    def record_pubkey(self, ip: str, username: str, fingerprint: str):
        with self._lock:
            p = self._get_or_create(ip)
            p.pubkeys.append({
                "username": username,
                "fingerprint": fingerprint,
                "timestamp": datetime.utcnow().isoformat()
            })
            self._save()

    def record_commands(self, ip: str, commands: list):
        with self._lock:
            p = self._get_or_create(ip)
            p.commands.extend(commands)
            p.calculate_risk()
            p.generate_tags()
            self._save()

    def record_http_request(self, ip: str, request: dict, geo: dict, is_sensitive: bool):
        with self._lock:
            p = self._get_or_create(ip)
            if not p.geo:
                p.geo = geo
            p.http_requests.append(request)
            if is_sensitive:
                p.sensitive_hits.append(request.get("path", ""))
            p.calculate_risk()
            p.generate_tags()
            self._save()

    def should_accept(self, ip: str) -> bool:
        """Accept login after threshold to enable deeper command capture."""
        return self._attempt_counts.get(ip, 0) >= ACCEPT_THRESHOLD

    def get_all_profiles(self) -> list[dict]:
        with self._lock:
            return [p.to_dict() for p in self._profiles.values()]

    def get_profile(self, ip: str) -> dict | None:
        with self._lock:
            p = self._profiles.get(ip)
            return p.to_dict() if p else None

    def get_top_attackers(self, n: int = 10) -> list[dict]:
        with self._lock:
            sorted_profiles = sorted(
                self._profiles.values(),
                key=lambda p: p.risk_score,
                reverse=True
            )
            return [p.to_dict() for p in sorted_profiles[:n]]

    def get_stats(self) -> dict:
        with self._lock:
            profiles = list(self._profiles.values())
            all_creds = [c for p in profiles for c in p.credentials]
            all_cmds = [c for p in profiles for c in p.commands]
            all_tags = [t for p in profiles for t in p.tags]
            top_usernames = defaultdict(int)
            top_passwords = defaultdict(int)
            for c in all_creds:
                top_usernames[c["username"]] += 1
                top_passwords[c["password"]] += 1
            tag_counts = defaultdict(int)
            for t in all_tags:
                tag_counts[t] += 1
            return {
                "total_attackers": len(profiles),
                "total_connections": sum(p.connection_count for p in profiles),
                "total_credential_attempts": len(all_creds),
                "total_commands": len(all_cmds),
                "top_usernames": sorted(top_usernames.items(), key=lambda x: -x[1])[:10],
                "top_passwords": sorted(top_passwords.items(), key=lambda x: -x[1])[:10],
                "tag_distribution": dict(tag_counts),
                "high_risk_count": sum(1 for p in profiles if p.risk_score >= 70),
            }
