"""Alerts API — list, triage, assign, suppress, and escalate alerts."""
from __future__ import annotations
import json
import uuid
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from api.auth import get_current_user
from storage.database import get_db

router = APIRouter()


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    disposition: Optional[str] = None
    disposition_note: Optional[str] = None
    suppressed: Optional[bool] = None
    tags: Optional[list[str]] = None


class EscalateToCase(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None


@router.get("/")
async def list_alerts(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    status: Optional[str] = Query(None),
    severity_label: Optional[str] = Query(None),
    hours: int = Query(168, ge=1, le=8760),
    entity: Optional[str] = None,
    rule_id: Optional[str] = None,
    assigned_to: Optional[str] = None,
    current_user=Depends(get_current_user),
):
    from datetime import timedelta
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
    where = ["first_seen > ?", "suppressed = 0"]
    params: list = [since]

    if status:
        where.append("status = ?"); params.append(status)
    if severity_label:
        where.append("severity_label = ?"); params.append(severity_label)
    if entity:
        where.append("entity LIKE ?"); params.append(f"%{entity}%")
    if rule_id:
        where.append("rule_id = ?"); params.append(rule_id)
    if assigned_to:
        where.append("assigned_to = ?"); params.append(assigned_to)

    sql = f"SELECT * FROM alerts WHERE {' AND '.join(where)} ORDER BY risk_score DESC, first_seen DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    async with await get_db() as db:
        rows = await db.execute_fetchall(sql, params)
        total_rows = await db.execute_fetchall(
            f"SELECT COUNT(*) as c FROM alerts WHERE {' AND '.join(where)}",
            params[:-2]
        )
        total = total_rows[0]["c"] if total_rows else 0

    alerts = [_deserialize(dict(r)) for r in rows]
    return {"total": total, "alerts": alerts, "limit": limit, "offset": offset}


@router.get("/summary")
async def alert_summary(current_user=Depends(get_current_user)):
    """Counts by severity and status for dashboard widgets."""
    async with await get_db() as db:
        by_sev = await db.execute_fetchall("""
            SELECT severity_label, COUNT(*) as count FROM alerts
            WHERE status = 'open' AND suppressed = 0
            GROUP BY severity_label
        """)
        by_status = await db.execute_fetchall("""
            SELECT status, COUNT(*) as count FROM alerts
            WHERE suppressed = 0 GROUP BY status
        """)
        recent = await db.execute_fetchall("""
            SELECT alert_id, rule_name, severity_label, risk_score, entity, first_seen
            FROM alerts WHERE suppressed = 0
            ORDER BY first_seen DESC LIMIT 10
        """)
        top_rules = await db.execute_fetchall("""
            SELECT rule_name, COUNT(*) as count FROM alerts
            WHERE first_seen > datetime('now', '-24 hours') AND suppressed = 0
            GROUP BY rule_name ORDER BY count DESC LIMIT 10
        """)
    return {
        "by_severity": {r["severity_label"]: r["count"] for r in by_sev},
        "by_status": {r["status"]: r["count"] for r in by_status},
        "recent": [dict(r) for r in recent],
        "top_rules": [dict(r) for r in top_rules],
    }


@router.get("/{alert_id}")
async def get_alert(alert_id: str, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        rows = await db.execute_fetchall("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        if not rows:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert = _deserialize(dict(rows[0]))

        # Fetch related events
        event_ids = alert.get("event_ids", [])[:20]
        related_events = []
        if event_ids:
            placeholders = ",".join("?" * len(event_ids))
            ev_rows = await db.execute_fetchall(
                f"SELECT * FROM events WHERE event_id IN ({placeholders})", event_ids
            )
            related_events = [dict(r) for r in ev_rows]

    alert["related_events"] = related_events
    return alert


@router.patch("/{alert_id}")
async def update_alert(alert_id: str, body: AlertUpdate, current_user=Depends(get_current_user)):
    updates = {}
    if body.status is not None:
        if body.status not in ("open", "investigating", "resolved", "false_positive", "closed"):
            raise HTTPException(status_code=400, detail="Invalid status")
        updates["status"] = body.status
    if body.assigned_to is not None:
        updates["assigned_to"] = body.assigned_to
    if body.disposition is not None:
        updates["disposition"] = body.disposition
        updates["disposition_note"] = body.disposition_note
    if body.suppressed is not None:
        updates["suppressed"] = 1 if body.suppressed else 0
    if body.tags is not None:
        updates["tags"] = json.dumps(body.tags)

    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")

    set_clause = ", ".join(f"{k} = ?" for k in updates)
    values = list(updates.values()) + [alert_id]

    async with await get_db() as db:
        await db.execute(f"UPDATE alerts SET {set_clause} WHERE alert_id = ?", values)
        await db.commit()

    await _audit(current_user["user_id"], current_user["username"],
                 "update_alert", "alert", alert_id, str(updates))
    return {"status": "ok", "alert_id": alert_id}


@router.post("/{alert_id}/escalate")
async def escalate_to_case(alert_id: str, body: EscalateToCase, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        rows = await db.execute_fetchall("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        if not rows:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert = dict(rows[0])

    # Create a case
    case_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    sla_hours = {"critical": 4, "high": 8, "medium": 24, "low": 72}.get(alert["severity_label"], 24)

    title = body.title or f"Incident: {alert['rule_name']}"
    desc = body.description or alert.get("description", "")
    sev = body.severity or alert["severity_label"]

    async with await get_db() as db:
        await db.execute("""
            INSERT INTO cases (case_id, title, description, severity, status,
                assigned_to, created_at, updated_at, sla_hours, alert_ids, notes, checklist)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (case_id, title, desc, sev, "open",
              current_user["username"], now, now, sla_hours,
              json.dumps([alert_id]),
              json.dumps([{"author": current_user["username"], "text": f"Case opened from alert {alert_id}", "ts": now}]),
              json.dumps([])))
        await db.execute("UPDATE alerts SET case_id = ?, status = 'investigating' WHERE alert_id = ?",
                         (case_id, alert_id))
        await db.commit()

    return {"case_id": case_id, "status": "ok"}


@router.post("/{alert_id}/suppress")
async def suppress_alert(alert_id: str, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        await db.execute("UPDATE alerts SET suppressed = 1 WHERE alert_id = ?", (alert_id,))
        await db.commit()
    return {"status": "ok"}


def _deserialize(row: dict) -> dict:
    for field in ("event_ids", "mitre_technique_ids", "tags"):
        if isinstance(row.get(field), str):
            try:
                row[field] = json.loads(row[field])
            except Exception:
                row[field] = []
    return row


async def _audit(user_id: str, username: str, action: str, rtype: str, rid: str, details: str):
    async with await get_db() as db:
        await db.execute("""
            INSERT INTO audit_log (log_id, timestamp, user_id, username, action, resource_type, resource_id, details)
            VALUES (?,?,?,?,?,?,?,?)
        """, (str(uuid.uuid4()), datetime.utcnow().isoformat(), user_id, username, action, rtype, rid, details))
        await db.commit()
