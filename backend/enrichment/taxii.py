"""
MISP / TAXII 2.1 threat intelligence feed integration.
Pulls IOCs from TAXII 2.1 servers and MISP instances.
Compatible with: MISP, OpenCTI, Anomali ThreatStream, EclecticIQ, Any TAXII 2.1 server.
"""
from __future__ import annotations
import asyncio
import json
import logging
import uuid
from datetime import datetime, timedelta
from typing import Optional

import httpx

from config import settings

log = logging.getLogger("apex.taxii")


class TaxiiClient:
    """
    Async TAXII 2.1 client.
    Fetches STIX 2.1 bundles and extracts IOCs.
    """

    def __init__(
        self,
        url: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        collection_id: Optional[str] = None,
    ):
        self.url = url.rstrip("/")
        self.username = username
        self.password = password
        self.api_key = api_key
        self.collection_id = collection_id

    def _headers(self) -> dict:
        headers = {
            "Accept": "application/taxii+json;version=2.1",
            "Content-Type": "application/taxii+json;version=2.1",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _auth(self):
        if self.username and self.password:
            return (self.username, self.password)
        return None

    async def discover(self) -> dict:
        """TAXII discovery endpoint."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(
                f"{self.url}/taxii2/",
                headers=self._headers(),
                auth=self._auth(),
            )
            resp.raise_for_status()
            return resp.json()

    async def list_collections(self, api_root: str = "api1") -> list[dict]:
        """List available TAXII collections."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(
                f"{self.url}/{api_root}/collections/",
                headers=self._headers(),
                auth=self._auth(),
            )
            resp.raise_for_status()
            data = resp.json()
            return data.get("collections", [])

    async def get_objects(
        self,
        api_root: str = "api1",
        collection_id: Optional[str] = None,
        added_after: Optional[str] = None,
        types: Optional[list[str]] = None,
    ) -> list[dict]:
        """
        Fetch STIX objects from a collection.
        Returns list of STIX objects.
        """
        cid = collection_id or self.collection_id or "default"
        params = {}
        if added_after:
            params["added_after"] = added_after
        if types:
            params["match[type]"] = ",".join(types)

        url = f"{self.url}/{api_root}/collections/{cid}/objects/"
        objects = []
        next_page = url

        while next_page:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.get(
                    next_page,
                    headers=self._headers(),
                    auth=self._auth(),
                    params=params if next_page == url else {},
                )
                if resp.status_code == 404:
                    log.warning("TAXII collection %s not found", cid)
                    break
                resp.raise_for_status()
                data = resp.json()
                objects.extend(data.get("objects", []))

                # Handle pagination (Link header or next field)
                next_page = data.get("next")
                if next_page and not next_page.startswith("http"):
                    next_page = f"{self.url}/{next_page}"

        return objects


class MISPClient:
    """
    Async MISP REST API client for fetching attributes/indicators.
    """

    def __init__(self, url: str, api_key: str, verify_ssl: bool = True):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.verify_ssl = verify_ssl

    def _headers(self) -> dict:
        return {
            "Authorization": self.api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def get_attributes(
        self,
        type_filter: Optional[list[str]] = None,
        to_ids: bool = True,
        limit: int = 5000,
    ) -> list[dict]:
        """Fetch MISP attributes (IOCs)."""
        payload: dict = {"limit": limit, "to_ids": int(to_ids)}
        if type_filter:
            payload["type_attribute"] = "|".join(type_filter)

        async with httpx.AsyncClient(timeout=60.0, verify=self.verify_ssl) as client:
            resp = await client.post(
                f"{self.url}/attributes/restSearch",
                headers=self._headers(),
                json={"request": payload},
            )
            resp.raise_for_status()
            data = resp.json()
            return data.get("response", {}).get("Attribute", [])

    async def get_events_since(self, days: int = 7) -> list[dict]:
        """Fetch recent MISP events."""
        since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
        async with httpx.AsyncClient(timeout=60.0, verify=self.verify_ssl) as client:
            resp = await client.get(
                f"{self.url}/events/index/searchdateFrom:{since}",
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()


def _stix_to_ioc(obj: dict) -> Optional[dict]:
    """
    Convert a STIX 2.1 indicator/observable to APEX IOC format.
    """
    stix_type = obj.get("type", "")
    now = datetime.utcnow().isoformat()

    ioc_base = {
        "ioc_id": obj.get("id", str(uuid.uuid4())).replace(":", "_"),
        "source": f"taxii:{obj.get('created_by_ref', 'unknown')}",
        "confidence": _stix_confidence(obj.get("confidence", 50)),
        "severity": _stix_severity(obj.get("labels", [])),
        "description": obj.get("description", ""),
        "tags": json.dumps(obj.get("labels", [])),
        "first_seen": obj.get("created", now),
        "last_seen": obj.get("modified", now),
        "expires_at": obj.get("valid_until"),
    }

    if stix_type == "indicator":
        pattern = obj.get("pattern", "")
        # Parse common STIX patterns
        extracted = _parse_stix_pattern(pattern)
        if not extracted:
            return None
        ioc_base.update(extracted)
        return ioc_base

    elif stix_type == "ipv4-addr":
        ioc_base.update({"type": "ip", "value": obj.get("value", "")})
        return ioc_base if ioc_base.get("value") else None

    elif stix_type == "domain-name":
        ioc_base.update({"type": "domain", "value": obj.get("value", "")})
        return ioc_base if ioc_base.get("value") else None

    elif stix_type == "file":
        hashes = obj.get("hashes", {})
        h = hashes.get("SHA-256") or hashes.get("MD5") or hashes.get("SHA-1")
        if h:
            htype = "sha256" if "SHA-256" in hashes else "md5" if "MD5" in hashes else "sha1"
            ioc_base.update({"type": htype, "value": h})
            return ioc_base

    elif stix_type == "url":
        ioc_base.update({"type": "url", "value": obj.get("value", "")})
        return ioc_base if ioc_base.get("value") else None

    return None


def _parse_stix_pattern(pattern: str) -> Optional[dict]:
    """
    Parse simplified STIX patterns like:
      [ipv4-addr:value = '1.2.3.4']
      [domain-name:value = 'evil.com']
      [file:hashes.'SHA-256' = 'abc...']
      [url:value = 'http://...']
    """
    import re
    if not pattern:
        return None

    # IP
    m = re.search(r"ipv4-addr:value\s*=\s*'([^']+)'", pattern)
    if m:
        return {"type": "ip", "value": m.group(1)}

    # Domain
    m = re.search(r"domain-name:value\s*=\s*'([^']+)'", pattern)
    if m:
        return {"type": "domain", "value": m.group(1)}

    # SHA-256
    m = re.search(r"hashes\.'SHA-256'\s*=\s*'([^']+)'", pattern)
    if m:
        return {"type": "sha256", "value": m.group(1)}

    # MD5
    m = re.search(r"hashes\.'MD5'\s*=\s*'([^']+)'", pattern)
    if m:
        return {"type": "md5", "value": m.group(1)}

    # URL
    m = re.search(r"url:value\s*=\s*'([^']+)'", pattern)
    if m:
        return {"type": "url", "value": m.group(1)}

    # Email
    m = re.search(r"email-addr:value\s*=\s*'([^']+)'", pattern)
    if m:
        return {"type": "email", "value": m.group(1)}

    return None


def _stix_confidence(raw: int) -> int:
    return max(0, min(100, int(raw)))


def _stix_severity(labels: list[str]) -> str:
    label_str = " ".join(labels).lower()
    if any(w in label_str for w in ("critical", "high-risk", "malicious")):
        return "critical"
    if "high" in label_str:
        return "high"
    if "medium" in label_str or "moderate" in label_str:
        return "medium"
    return "low"


def _misp_attr_to_ioc(attr: dict) -> Optional[dict]:
    """Convert a MISP attribute to APEX IOC format."""
    misp_type = attr.get("type", "")
    value = attr.get("value", "")
    if not value:
        return None

    type_map = {
        "ip-src": "ip", "ip-dst": "ip", "ip-src|port": "ip", "ip-dst|port": "ip",
        "domain": "domain", "hostname": "domain",
        "md5": "md5", "sha1": "sha1", "sha256": "sha256",
        "url": "url", "uri": "url",
        "email-src": "email", "email-dst": "email",
    }
    ioc_type = type_map.get(misp_type)
    if not ioc_type:
        return None

    # For ip|port types, strip the port
    if "|" in value and ioc_type == "ip":
        value = value.split("|")[0]

    now = datetime.utcnow().isoformat()
    return {
        "ioc_id": f"misp_{attr.get('id', uuid.uuid4())}",
        "type": ioc_type,
        "value": value,
        "source": f"misp:{attr.get('event_id', 'unknown')}",
        "confidence": 80 if attr.get("to_ids") else 50,
        "severity": "high" if attr.get("to_ids") else "medium",
        "description": attr.get("comment", ""),
        "tags": json.dumps(attr.get("tags", [])),
        "first_seen": attr.get("timestamp", now),
        "last_seen": now,
        "expires_at": None,
    }


async def import_taxii_feed(
    url: str,
    api_root: str = "api1",
    collection_id: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    api_key: Optional[str] = None,
    added_after: Optional[str] = None,
) -> dict:
    """
    Pull IOCs from a TAXII 2.1 server and store in the APEX database.
    Returns summary of imported IOCs.
    """
    from storage.database import get_db

    client = TaxiiClient(url, username, password, api_key, collection_id)

    log.info("Starting TAXII import from %s", url)
    objects = await client.get_objects(
        api_root=api_root,
        collection_id=collection_id,
        added_after=added_after,
        types=["indicator", "ipv4-addr", "domain-name", "file", "url"],
    )

    imported = 0
    errors = 0
    now = datetime.utcnow().isoformat()

    async with await get_db() as db:
        for obj in objects:
            ioc = _stix_to_ioc(obj)
            if not ioc:
                continue
            try:
                await db.execute("""
                    INSERT OR REPLACE INTO ioc_feed
                    (ioc_id, type, value, source, confidence, severity,
                     description, tags, first_seen, last_seen, expires_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    ioc["ioc_id"], ioc["type"], ioc["value"], ioc["source"],
                    ioc["confidence"], ioc["severity"], ioc.get("description", ""),
                    ioc.get("tags", "[]"), ioc["first_seen"], ioc["last_seen"],
                    ioc.get("expires_at"),
                ))
                imported += 1
            except Exception as e:
                log.debug("IOC insert error: %s", e)
                errors += 1

        await db.commit()

    log.info("TAXII import complete: %d imported, %d errors", imported, errors)
    return {
        "source": url,
        "objects_fetched": len(objects),
        "iocs_imported": imported,
        "errors": errors,
        "timestamp": now,
    }


async def import_misp_feed(
    url: str,
    api_key: str,
    days: int = 7,
    verify_ssl: bool = True,
) -> dict:
    """
    Pull IOCs from a MISP instance.
    Returns summary of imported IOCs.
    """
    from storage.database import get_db

    client = MISPClient(url, api_key, verify_ssl)

    log.info("Starting MISP import from %s (last %d days)", url, days)
    attributes = await client.get_attributes(
        type_filter=["ip-src", "ip-dst", "domain", "hostname", "md5", "sha256", "url"],
        to_ids=True,
    )

    imported = 0
    errors = 0

    async with await get_db() as db:
        for attr in attributes:
            ioc = _misp_attr_to_ioc(attr)
            if not ioc:
                continue
            try:
                await db.execute("""
                    INSERT OR REPLACE INTO ioc_feed
                    (ioc_id, type, value, source, confidence, severity,
                     description, tags, first_seen, last_seen, expires_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    ioc["ioc_id"], ioc["type"], ioc["value"], ioc["source"],
                    ioc["confidence"], ioc["severity"], ioc.get("description", ""),
                    ioc.get("tags", "[]"), ioc["first_seen"], ioc["last_seen"],
                    ioc.get("expires_at"),
                ))
                imported += 1
            except Exception as e:
                log.debug("MISP IOC insert error: %s", e)
                errors += 1

        await db.commit()

    log.info("MISP import complete: %d imported, %d errors", imported, errors)
    return {
        "source": url,
        "attributes_fetched": len(attributes),
        "iocs_imported": imported,
        "errors": errors,
    }
