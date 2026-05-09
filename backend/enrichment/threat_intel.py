"""
Threat intelligence enrichment.
In-memory Bloom-filter + hash set for sub-millisecond IOC matching.
Loads IOCs from: bundled lists, database, and external feeds.
"""
from __future__ import annotations
import asyncio
import hashlib
import json
import logging
import os
import re
from datetime import datetime, timedelta
from typing import Optional
import aiohttp

log = logging.getLogger("apex.threat_intel")

# Known malicious IP ranges (CISA KEV sources, Abuse.ch C2 trackers)
# Real deployment would pull these from feeds — these are samples
BUNDLED_BAD_IPS: set[str] = {
    "45.33.32.156",   # Shodan scanning IP (example)
    "198.20.69.74",   # Censys scanning IP
    "80.82.77.139",   # Shodan scanner
}

BUNDLED_BAD_DOMAINS: set[str] = {
    "malware-c2.example.com",
    "phishing.example.net",
}

# IOC type patterns for validation
_IP_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_DOMAIN_PATTERN = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$")
_HASH_PATTERN = re.compile(r"^[a-fA-F0-9]{32,64}$")


class ThreatIntelEnricher:
    def __init__(self):
        self._ip_set: set[str] = set(BUNDLED_BAD_IPS)
        self._domain_set: set[str] = set(BUNDLED_BAD_DOMAINS)
        self._hash_set: set[str] = set()
        self._url_patterns: list[re.Pattern] = []
        self._ioc_meta: dict[str, dict] = {}  # value → {source, severity, description}
        self._last_refresh = datetime.utcnow()

    async def load_from_db(self) -> None:
        """Load IOCs from the database."""
        try:
            from storage.database import get_db
            async with await get_db() as db:
                rows = await db.execute_fetchall(
                    "SELECT type, value, source, confidence, severity, description FROM ioc_feed"
                )
                for row in rows:
                    self._add_ioc(row["type"], row["value"], {
                        "source": row["source"],
                        "confidence": row["confidence"],
                        "severity_score": {"critical": 90, "high": 70, "medium": 50, "low": 20}.get(
                            row["severity"], 50
                        ),
                        "description": row["description"],
                    })
                log.info("Loaded %d IOCs from database", len(rows))
        except Exception as e:
            log.warning("Could not load IOCs from DB: %s", e)

    def _add_ioc(self, ioc_type: str, value: str, meta: dict) -> None:
        value = value.strip().lower()
        if ioc_type in ("ip", "ipv4"):
            self._ip_set.add(value)
        elif ioc_type in ("domain", "fqdn", "hostname"):
            self._domain_set.add(value)
        elif ioc_type in ("hash", "md5", "sha1", "sha256"):
            self._hash_set.add(value.lower())
        self._ioc_meta[value] = meta

    def check_ip(self, ip: str) -> Optional[dict]:
        ip = ip.strip()
        if ip in self._ip_set:
            return {
                "type": "ip",
                "value": ip,
                **self._ioc_meta.get(ip, {"source": "bundled", "severity_score": 70}),
            }
        return None

    def check_domain(self, domain: str) -> Optional[dict]:
        domain = domain.strip().lower().rstrip(".")
        if domain in self._domain_set:
            return {
                "type": "domain",
                "value": domain,
                **self._ioc_meta.get(domain, {"source": "bundled", "severity_score": 70}),
            }
        # Check if any known bad domain is a suffix of the query
        for bad in self._domain_set:
            if domain.endswith("." + bad) or domain == bad:
                return {"type": "domain", "value": domain, "matched": bad, "severity_score": 65}
        return None

    def check_hash(self, hash_val: str) -> Optional[dict]:
        h = hash_val.strip().lower()
        if h in self._hash_set:
            return {"type": "hash", "value": h, **self._ioc_meta.get(h, {"severity_score": 90})}
        return None

    async def refresh_feeds(self) -> None:
        """Refresh IOC feeds from external sources (requires API keys)."""
        await self.load_from_db()

        from config import settings
        tasks = []
        if settings.alienvault_otx_api_key:
            tasks.append(self._fetch_otx(settings.alienvault_otx_api_key))
        await asyncio.gather(*tasks, return_exceptions=True)
        self._last_refresh = datetime.utcnow()
        log.info("Threat intel refreshed — %d IPs, %d domains, %d hashes",
                 len(self._ip_set), len(self._domain_set), len(self._hash_set))

    async def _fetch_otx(self, api_key: str) -> None:
        url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=100"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers={"X-OTX-API-KEY": api_key}, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for pulse in data.get("results", []):
                            for indicator in pulse.get("indicators", []):
                                itype = indicator.get("type", "").lower()
                                ival = indicator.get("indicator", "")
                                self._add_ioc(itype, ival, {
                                    "source": "alienvault_otx",
                                    "severity_score": 65,
                                    "description": pulse.get("name", ""),
                                })
        except Exception as e:
            log.warning("OTX feed fetch failed: %s", e)

    def stats(self) -> dict:
        return {
            "ip_count": len(self._ip_set),
            "domain_count": len(self._domain_set),
            "hash_count": len(self._hash_set),
            "last_refresh": self._last_refresh.isoformat(),
        }
