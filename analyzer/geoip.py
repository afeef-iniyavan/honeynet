"""
GeoIP Lookup - Resolves IP addresses to geographic and ASN data.
Uses ip-api.com (free, no key needed) with local caching.
"""

import json
import os
import time
import urllib.request
from typing import Any

CACHE_PATH = "logs/geoip_cache.json"
RATE_LIMIT_DELAY = 1.5  # seconds between requests (ip-api allows 45/min free)


class GeoIPLookup:
    def __init__(self):
        self._cache: dict[str, dict] = {}
        self._last_request = 0.0
        self._load_cache()

    def _load_cache(self):
        if os.path.exists(CACHE_PATH):
            try:
                with open(CACHE_PATH) as f:
                    self._cache = json.load(f)
            except Exception:
                self._cache = {}

    def _save_cache(self):
        os.makedirs("logs", exist_ok=True)
        with open(CACHE_PATH, "w") as f:
            json.dump(self._cache, f, indent=2)

    def lookup(self, ip: str) -> dict[str, Any]:
        """Lookup IP geo data. Returns cached result if available."""
        if ip in ("127.0.0.1", "::1", "localhost"):
            return {"country": "Local", "city": "Localhost", "org": "Local"}

        if ip in self._cache:
            return self._cache[ip]

        # Rate limiting
        elapsed = time.time() - self._last_request
        if elapsed < RATE_LIMIT_DELAY:
            time.sleep(RATE_LIMIT_DELAY - elapsed)

        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,zip,lat,lon,isp,org,as,query"
            with urllib.request.urlopen(url, timeout=5) as resp:
                data = json.loads(resp.read().decode())
            self._last_request = time.time()

            if data.get("status") == "success":
                result = {
                    "country": data.get("country", "Unknown"),
                    "country_code": data.get("countryCode", ""),
                    "region": data.get("regionName", ""),
                    "city": data.get("city", ""),
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                    "isp": data.get("isp", ""),
                    "org": data.get("org", ""),
                    "asn": data.get("as", ""),
                }
            else:
                result = {"country": "Unknown", "error": data.get("message", "lookup failed")}

            self._cache[ip] = result
            self._save_cache()
            return result

        except Exception as e:
            return {"country": "Unknown", "error": str(e)}
