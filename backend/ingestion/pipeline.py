"""
Ingestion pipeline: Decode → Parse → Normalize → Enrich → Detect → Store → Broadcast.
Each stage is async and non-blocking.
"""
from __future__ import annotations
import asyncio
import logging
from datetime import datetime
from typing import Optional

from schema.unified_event import UnifiedEvent
from ingestion.decoder import detect_and_parse
from ingestion.parsers import ALL_PARSERS
from storage.database import insert_event
from enrichment.geoip import GeoIPEnricher
from enrichment.threat_intel import ThreatIntelEnricher

log = logging.getLogger("apex.pipeline")

_geoip = GeoIPEnricher()
_threat_intel = ThreatIntelEnricher()

# Broadcast queues for WebSocket stream (registered by API layer)
_ws_queues: list[asyncio.Queue] = []


def register_ws_queue(q: asyncio.Queue) -> None:
    _ws_queues.append(q)


def unregister_ws_queue(q: asyncio.Queue) -> None:
    _ws_queues.discard(q) if hasattr(_ws_queues, "discard") else None
    if q in _ws_queues:
        _ws_queues.remove(q)


async def process_raw(raw: str | bytes, collector_ip: Optional[str] = None) -> list[UnifiedEvent]:
    """Entry point — accept raw bytes/string from any transport, return processed events."""
    decoded_list = detect_and_parse(raw)
    results = []
    for decoded in decoded_list:
        try:
            event = await _process_single(decoded, collector_ip)
            if event:
                results.append(event)
        except Exception as e:
            log.warning("Pipeline error: %s", e)
    return results


async def _process_single(decoded: dict, collector_ip: Optional[str]) -> Optional[UnifiedEvent]:
    # Stage 1 — Parse
    event = _parse(decoded)
    if not event:
        return None

    # Stage 2 — Set metadata
    event.ingested_at = datetime.utcnow()
    event.collector_ip = collector_ip

    # Stage 3 — Enrich (async, non-blocking)
    await asyncio.gather(
        _enrich_geoip(event),
        _enrich_threat_intel(event),
        return_exceptions=True
    )

    # Stage 4 — Store
    event_dict = event.to_dict()
    # Serialize datetime objects
    for k, v in event_dict.items():
        if isinstance(v, datetime):
            event_dict[k] = v.isoformat()

    await insert_event(event_dict)

    # Stage 5 — Detect (import here to avoid circular imports)
    asyncio.create_task(_run_detection(event))

    # Stage 6 — Broadcast to WebSocket subscribers
    _broadcast(event_dict)

    return event


def _parse(decoded: dict) -> Optional[UnifiedEvent]:
    for parser in ALL_PARSERS:
        try:
            if parser.can_parse(decoded):
                event = parser.parse(decoded)
                if event:
                    return event
        except Exception as e:
            log.debug("Parser %s failed: %s", parser.name, e)
    return None


async def _enrich_geoip(event: UnifiedEvent) -> None:
    if event.src_ip:
        event.src_geo = _geoip.lookup(event.src_ip)
    if event.dest_ip:
        event.dest_geo = _geoip.lookup(event.dest_ip)


async def _enrich_threat_intel(event: UnifiedEvent) -> None:
    hits = []
    if event.src_ip:
        hit = _threat_intel.check_ip(event.src_ip)
        if hit:
            hits.append(hit)
            event.threat_score = max(event.threat_score, hit.get("severity_score", 50))
            event.tags.append("ioc_match:ip")
            event.kill_chain_stage = event.kill_chain_stage or "initial_access"
    if event.dest_ip:
        hit = _threat_intel.check_ip(event.dest_ip)
        if hit:
            hits.append(hit)
    if event.extra.get("domain"):
        hit = _threat_intel.check_domain(event.extra["domain"])
        if hit:
            hits.append(hit)
            event.threat_score = max(event.threat_score, hit.get("severity_score", 60))
    if hits:
        event.ioc_matches = hits
        event.set_severity(max(event.severity, event.threat_score))


def _broadcast(event_dict: dict) -> None:
    dead = []
    for q in _ws_queues:
        try:
            q.put_nowait(event_dict)
        except asyncio.QueueFull:
            dead.append(q)
    for q in dead:
        if q in _ws_queues:
            _ws_queues.remove(q)


async def _run_detection(event: UnifiedEvent) -> None:
    try:
        from detection.sigma_engine import SigmaEngine
        engine = SigmaEngine.get_instance()
        await engine.evaluate(event)
    except Exception as e:
        log.debug("Detection error: %s", e)
