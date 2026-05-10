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
        from detection.correlation import correlate
        from detection.ueba import analyze_event
        from detection.dga_detector import analyze_dns_event
        from detection.beaconing import record_connection

        event_dict = event.to_dict()
        for k, v in event_dict.items():
            if isinstance(v, datetime):
                event_dict[k] = v.isoformat()

        engine = SigmaEngine.get_instance()
        await engine.evaluate(event)

        # Correlation chains
        asyncio.create_task(_safe(correlate(event)))

        # UEBA behavioral analysis (run for auth, network, and access events)
        if event.event_type in ("authentication", "network", "file", "process_creation"):
            asyncio.create_task(_safe(analyze_event(event_dict)))

        # DGA detection (run for DNS-related events)
        if event.event_type in ("dns", "network") or event.extra.get("query_name"):
            dga_result = analyze_dns_event(event_dict)
            if dga_result:
                asyncio.create_task(_create_dga_alert(event_dict, dga_result))

        # Beaconing detection (run for all outbound network events)
        if event.src_ip and event.dest_ip:
            asyncio.create_task(_safe(record_connection(event_dict)))

    except Exception as e:
        log.debug("Detection error: %s", e)


async def _safe(coro) -> None:
    try:
        await coro
    except Exception as e:
        log.debug("Detection subtask error: %s", e)


async def _create_dga_alert(event_dict: dict, dga_result: dict) -> None:
    import json
    import uuid
    from datetime import datetime
    from storage.database import get_db
    from notifications.notifier import dispatch_alert

    domain = dga_result["domain"]
    score = dga_result["score"]
    now = datetime.utcnow().isoformat()
    alert_id = str(uuid.uuid4())
    severity = "high" if score >= 75 else "medium"
    severity_num = 72 if score >= 75 else 45

    alert = {
        "alert_id": alert_id,
        "rule_id": "dga:domain_generation_algorithm",
        "rule_name": "DGA Domain Detected",
        "severity": severity_num,
        "severity_label": severity,
        "title": f"DGA Domain Detected: {domain}",
        "description": (
            f"Domain '{domain}' has characteristics of algorithmic generation "
            f"(score={score}/100, confidence={dga_result['confidence']:.0%}). "
            f"Reasons: {', '.join(dga_result['reasons'])}"
        ),
        "status": "open",
        "event_ids": json.dumps([event_dict.get("event_id", "")]),
        "entity": event_dict.get("src_ip") or event_dict.get("host_name") or "",
        "entity_type": "ip",
        "src_ip": event_dict.get("src_ip"),
        "dest_ip": event_dict.get("dest_ip"),
        "host_name": event_dict.get("host_name"),
        "user": event_dict.get("user"),
        "mitre_technique_ids": json.dumps(["T1568.002", "T1583.001"]),
        "kill_chain_stage": "command_and_control",
        "risk_score": score,
        "count": 1,
        "first_seen": now,
        "last_seen": now,
        "suppressed": 0,
        "tags": json.dumps(["dga", "dns", "c2"]),
        "extra": json.dumps({"dga_analysis": dga_result}),
    }

    try:
        async with await get_db() as db:
            existing = await db.execute_fetchall(
                "SELECT alert_id FROM alerts WHERE rule_id='dga:domain_generation_algorithm' "
                "AND description LIKE ? AND status='open'",
                (f"%{domain}%",)
            )
            if existing:
                await db.execute(
                    "UPDATE alerts SET last_seen=?, count=count+1 WHERE alert_id=?",
                    (now, existing[0]["alert_id"])
                )
                await db.commit()
                return
            await db.execute("""
                INSERT INTO alerts
                (alert_id, rule_id, rule_name, severity, severity_label, title,
                 description, status, event_ids, entity, entity_type, src_ip,
                 dest_ip, host_name, user, mitre_technique_ids, kill_chain_stage,
                 risk_score, count, first_seen, last_seen, suppressed, tags, extra)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, tuple(alert.values()))
            await db.commit()
        asyncio.create_task(_safe(dispatch_alert(alert)))
        log.warning("DGA alert: %s (score=%d)", domain, score)
    except Exception as e:
        log.debug("DGA alert persistence error: %s", e)
