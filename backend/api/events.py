"""Events API — query, stream, and ingest events."""
from __future__ import annotations
import asyncio
import json
from typing import Optional

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from api.auth import get_current_user
from ingestion.pipeline import process_raw, register_ws_queue, unregister_ws_queue
from storage.database import query_events, count_events

router = APIRouter()


class IngestPayload(BaseModel):
    events: list[dict] | dict


@router.get("/")
async def list_events(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    hours: int = Query(24, ge=1, le=8760),
    severity_min: int = Query(0, ge=0, le=100),
    src_ip: Optional[str] = None,
    host_name: Optional[str] = None,
    user: Optional[str] = None,
    event_type: Optional[str] = None,
    search: Optional[str] = None,
    current_user=Depends(get_current_user),
):
    events = await query_events(
        limit=limit, offset=offset, hours=hours, severity_min=severity_min,
        src_ip=src_ip, host_name=host_name, user=user,
        event_type=event_type, search=search,
    )
    total = await count_events(hours=hours, severity_min=severity_min)
    return {"total": total, "events": events, "limit": limit, "offset": offset}


@router.post("/ingest")
async def http_ingest(payload: IngestPayload, current_user=Depends(get_current_user)):
    """Authenticated HTTP event ingestion for internal tools."""
    data = payload.events if isinstance(payload.events, list) else [payload.events]
    results = []
    for item in data:
        raw = json.dumps(item)
        events = await process_raw(raw.encode())
        results.extend([e.event_id for e in events])
    return {"status": "ok", "event_ids": results}


@router.get("/stats")
async def event_stats(
    hours: int = Query(24, ge=1, le=168),
    current_user=Depends(get_current_user)
):
    """Return event count and distribution stats for the given time window."""
    from storage.database import get_db
    from datetime import datetime, timedelta
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()

    async with await get_db() as db:
        total = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM events WHERE timestamp_utc > ?", (since,)
        ))[0]["c"]

        by_severity = await db.execute_fetchall("""
            SELECT severity_label, COUNT(*) as count FROM events
            WHERE timestamp_utc > ? GROUP BY severity_label ORDER BY count DESC
        """, (since,))

        by_type = await db.execute_fetchall("""
            SELECT event_type, COUNT(*) as count FROM events
            WHERE timestamp_utc > ? GROUP BY event_type ORDER BY count DESC LIMIT 10
        """, (since,))

        top_sources = await db.execute_fetchall("""
            SELECT host_name, COUNT(*) as count FROM events
            WHERE timestamp_utc > ? AND host_name IS NOT NULL
            GROUP BY host_name ORDER BY count DESC LIMIT 10
        """, (since,))

        top_ips = await db.execute_fetchall("""
            SELECT src_ip, COUNT(*) as count FROM events
            WHERE timestamp_utc > ? AND src_ip IS NOT NULL
            GROUP BY src_ip ORDER BY count DESC LIMIT 10
        """, (since,))

        eps_data = await db.execute_fetchall("""
            SELECT strftime('%H:%M', timestamp_utc) as minute,
                   COUNT(*) as count
            FROM events WHERE timestamp_utc > datetime('now', '-1 hour')
            GROUP BY minute ORDER BY minute
        """)

    return {
        "total": total,
        "by_severity": [dict(r) for r in by_severity],
        "by_type": [dict(r) for r in by_type],
        "top_sources": [dict(r) for r in top_sources],
        "top_ips": [dict(r) for r in top_ips],
        "eps_timeline": [dict(r) for r in eps_data],
    }


@router.websocket("/stream")
async def event_stream(ws: WebSocket):
    """WebSocket endpoint — streams live events to the SOC dashboard."""
    await ws.accept()
    q: asyncio.Queue = asyncio.Queue(maxsize=500)
    register_ws_queue(q)
    try:
        while True:
            try:
                event = await asyncio.wait_for(q.get(), timeout=30.0)
                await ws.send_json(event)
            except asyncio.TimeoutError:
                # Send keepalive ping
                await ws.send_json({"type": "ping"})
            except asyncio.QueueEmpty:
                pass
    except WebSocketDisconnect:
        pass
    finally:
        unregister_ws_queue(q)
