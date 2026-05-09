"""Asset inventory and identity store API."""
from __future__ import annotations
import csv
import io
import json
import uuid
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from api.auth import get_current_user
from storage.database import get_db

router = APIRouter()


class AssetCreate(BaseModel):
    hostname: Optional[str] = None
    ip_addresses: list[str] = []
    mac_address: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    owner: Optional[str] = None
    business_unit: Optional[str] = None
    criticality: int = 3
    tags: list[str] = []


class AssetUpdate(BaseModel):
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    owner: Optional[str] = None
    business_unit: Optional[str] = None
    criticality: Optional[int] = None
    tags: Optional[list[str]] = None
    edr_status: Optional[str] = None


@router.get("/")
async def list_assets(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    search: Optional[str] = None,
    criticality: Optional[int] = None,
    business_unit: Optional[str] = None,
    edr_status: Optional[str] = None,
    current_user=Depends(get_current_user),
):
    where = ["1=1"]
    params: list = []
    if search:
        where.append("(hostname LIKE ? OR ip_addresses LIKE ? OR owner LIKE ?)")
        params.extend([f"%{search}%"] * 3)
    if criticality is not None:
        where.append("criticality = ?"); params.append(criticality)
    if business_unit:
        where.append("business_unit = ?"); params.append(business_unit)
    if edr_status:
        where.append("edr_status = ?"); params.append(edr_status)

    sql = f"SELECT * FROM assets WHERE {' AND '.join(where)} ORDER BY criticality ASC, last_seen DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    async with await get_db() as db:
        rows = await db.execute_fetchall(sql, params)
        total_rows = await db.execute_fetchall(
            f"SELECT COUNT(*) as c FROM assets WHERE {' AND '.join(where)}", params[:-2]
        )
        total = total_rows[0]["c"] if total_rows else 0

    return {"total": total, "assets": [_deser(dict(r)) for r in rows]}


@router.get("/summary")
async def asset_summary(current_user=Depends(get_current_user)):
    async with await get_db() as db:
        total = (await db.execute_fetchall("SELECT COUNT(*) as c FROM assets"))[0]["c"]
        by_crit = await db.execute_fetchall(
            "SELECT criticality, COUNT(*) as count FROM assets GROUP BY criticality ORDER BY criticality"
        )
        by_edr = await db.execute_fetchall(
            "SELECT edr_status, COUNT(*) as count FROM assets GROUP BY edr_status"
        )
        silent = await db.execute_fetchall("""
            SELECT COUNT(*) as count FROM assets
            WHERE last_seen < datetime('now', '-24 hours')
        """)
    return {
        "total": total,
        "by_criticality": {str(r["criticality"]): r["count"] for r in by_crit},
        "by_edr_status": {r["edr_status"]: r["count"] for r in by_edr},
        "silent_24h": silent[0]["count"] if silent else 0,
    }


@router.post("/", status_code=201)
async def create_asset(body: AssetCreate, current_user=Depends(get_current_user)):
    asset_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    async with await get_db() as db:
        await db.execute("""
            INSERT OR IGNORE INTO assets
            (asset_id, hostname, ip_addresses, mac_address, os_name, os_version,
             owner, business_unit, criticality, tags, first_seen, last_seen, edr_status)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            asset_id, body.hostname, json.dumps(body.ip_addresses),
            body.mac_address, body.os_name, body.os_version,
            body.owner, body.business_unit, body.criticality,
            json.dumps(body.tags), now, now, "unknown",
        ))
        await db.commit()
    return {"asset_id": asset_id}


@router.get("/{asset_id}")
async def get_asset(asset_id: str, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        rows = await db.execute_fetchall("SELECT * FROM assets WHERE asset_id = ?", (asset_id,))
        if not rows:
            raise HTTPException(status_code=404, detail="Asset not found")
        asset = _deser(dict(rows[0]))

        # Recent alerts for this asset
        hostname = asset.get("hostname", "")
        alerts = await db.execute_fetchall("""
            SELECT alert_id, rule_name, severity_label, risk_score, first_seen
            FROM alerts WHERE host_name = ? ORDER BY first_seen DESC LIMIT 10
        """, (hostname,))
        asset["recent_alerts"] = [dict(r) for r in alerts]

        # Recent events
        events = await db.execute_fetchall("""
            SELECT event_id, event_type, outcome, severity_label, timestamp_utc
            FROM events WHERE host_name = ? ORDER BY timestamp_utc DESC LIMIT 20
        """, (hostname,))
        asset["recent_events"] = [dict(r) for r in events]

    return asset


@router.patch("/{asset_id}")
async def update_asset(asset_id: str, body: AssetUpdate, current_user=Depends(get_current_user)):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if "tags" in updates:
        updates["tags"] = json.dumps(updates["tags"])
    updates["last_seen"] = datetime.utcnow().isoformat()
    set_clause = ", ".join(f"{k} = ?" for k in updates)
    async with await get_db() as db:
        await db.execute(f"UPDATE assets SET {set_clause} WHERE asset_id = ?",
                         list(updates.values()) + [asset_id])
        await db.commit()
    return {"status": "ok"}


@router.delete("/{asset_id}")
async def delete_asset(asset_id: str, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        await db.execute("DELETE FROM assets WHERE asset_id = ?", (asset_id,))
        await db.commit()
    return {"status": "deleted"}


async def upsert_asset_from_event(hostname: str, ip: Optional[str] = None) -> None:
    """Auto-create or update asset record when seen in a log event."""
    if not hostname:
        return
    now = datetime.utcnow().isoformat()
    async with await get_db() as db:
        existing = await db.execute_fetchall(
            "SELECT asset_id, ip_addresses FROM assets WHERE hostname = ?", (hostname,)
        )
        if existing:
            asset = dict(existing[0])
            ips = json.loads(asset.get("ip_addresses") or "[]")
            if ip and ip not in ips:
                ips.append(ip)
            await db.execute(
                "UPDATE assets SET last_seen = ?, ip_addresses = ? WHERE asset_id = ?",
                (now, json.dumps(ips), asset["asset_id"])
            )
        else:
            await db.execute("""
                INSERT INTO assets (asset_id, hostname, ip_addresses, first_seen, last_seen, criticality, edr_status, tags)
                VALUES (?,?,?,?,?,?,?,?)
            """, (str(uuid.uuid4()), hostname, json.dumps([ip] if ip else []),
                  now, now, 3, "unknown", "[]"))
        await db.commit()


def _deser(row: dict) -> dict:
    for f in ("ip_addresses", "tags"):
        if isinstance(row.get(f), str):
            try:
                row[f] = json.loads(row[f])
            except Exception:
                row[f] = []
    return row
