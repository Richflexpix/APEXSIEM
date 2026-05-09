"""
GeoIP enrichment using MaxMind GeoLite2 (bundled) or fallback heuristics.
Falls back gracefully if the database file is not present.
"""
from __future__ import annotations
import ipaddress
import logging
from typing import Optional
from schema.unified_event import GeoInfo
from config import settings

log = logging.getLogger("apex.geoip")

# Private / reserved IP ranges — never geolocated
_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
]


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETS)
    except ValueError:
        return True


class GeoIPEnricher:
    def __init__(self):
        self._reader = None
        self._available = False
        if settings.geoip_enabled:
            self._try_load()

    def _try_load(self) -> None:
        try:
            import geoip2.database
            self._reader = geoip2.database.Reader(settings.geoip_db_path)
            self._available = True
            log.info("GeoIP database loaded: %s", settings.geoip_db_path)
        except FileNotFoundError:
            log.info(
                "GeoIP database not found at %s — enrichment disabled. "
                "Download GeoLite2-City.mmdb from MaxMind and place it in data/",
                settings.geoip_db_path
            )
        except ImportError:
            log.warning("geoip2 library not available")
        except Exception as e:
            log.warning("GeoIP load failed: %s", e)

    def lookup(self, ip: str) -> Optional[GeoInfo]:
        if not ip or _is_private(ip):
            return None
        if not self._available or not self._reader:
            return self._heuristic(ip)
        try:
            r = self._reader.city(ip)
            return GeoInfo(
                country_code=r.country.iso_code,
                country_name=r.country.name,
                city=r.city.name,
                latitude=float(r.location.latitude or 0),
                longitude=float(r.location.longitude or 0),
                asn=None,
                asn_org=None,
            )
        except Exception:
            return None

    def _heuristic(self, ip: str) -> Optional[GeoInfo]:
        """Very rough heuristic based on first octet — used when no GeoIP DB."""
        try:
            first = int(ip.split(".")[0])
        except (ValueError, IndexError):
            return None
        # Rough regional hints only — not accurate, just for demo
        if first in range(1, 10):
            return GeoInfo(country_code="US", country_name="United States (approx)")
        if first in range(80, 100):
            return GeoInfo(country_code="EU", country_name="Europe (approx)")
        return GeoInfo(country_code="XX", country_name="Unknown")
