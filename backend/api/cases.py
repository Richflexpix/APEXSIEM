"""Case management API — incident lifecycle, notes, checklist, evidence."""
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


class CaseCreate(BaseModel):
    title: str
    description: Optional[str] = ""
    severity: str = "medium"
    assigned_to: Optional[str] = None
    alert_ids: list[str] = []


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    disposition: Optional[str] = None


class NoteAdd(BaseModel):
    text: str


class ChecklistItem(BaseModel):
    text: str
    done: bool = False


@router.get("/")
async def list_cases(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    assigned_to: Optional[str] = None,
    current_user=Depends(get_current_user),
):
    where = ["1=1"]
    params: list = []
    if status:
        where.append("status = ?"); params.append(status)
    if severity:
        where.append("severity = ?"); params.append(severity)
    if assigned_to:
        where.append("assigned_to = ?"); params.append(assigned_to)

    sql = f"SELECT * FROM cases WHERE {' AND '.join(where)} ORDER BY created_at DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    async with await get_db() as db:
        rows = await db.execute_fetchall(sql, params)
        total_rows = await db.execute_fetchall(
            f"SELECT COUNT(*) as c FROM cases WHERE {' AND '.join(where)}", params[:-2]
        )
        total = total_rows[0]["c"] if total_rows else 0

    return {"total": total, "cases": [_deser(dict(r)) for r in rows], "limit": limit, "offset": offset}


@router.post("/", status_code=201)
async def create_case(body: CaseCreate, current_user=Depends(get_current_user)):
    case_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    sla = {"critical": 4, "high": 8, "medium": 24, "low": 72}.get(body.severity, 24)

    async with await get_db() as db:
        await db.execute("""
            INSERT INTO cases (case_id, title, description, severity, status,
                assigned_to, created_at, updated_at, sla_hours, alert_ids,
                notes, checklist, tags)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            case_id, body.title, body.description, body.severity, "open",
            body.assigned_to or current_user["username"],
            now, now, sla, json.dumps(body.alert_ids),
            json.dumps([{"author": current_user["username"],
                         "text": "Case opened", "ts": now}]),
            json.dumps([]), json.dumps([]),
        ))
        if body.alert_ids:
            for aid in body.alert_ids:
                await db.execute(
                    "UPDATE alerts SET case_id = ?, status = 'investigating' WHERE alert_id = ?",
                    (case_id, aid)
                )
        await db.commit()

    return {"case_id": case_id, "status": "created"}


@router.get("/summary")
async def case_summary(current_user=Depends(get_current_user)):
    async with await get_db() as db:
        by_status = await db.execute_fetchall(
            "SELECT status, COUNT(*) as count FROM cases GROUP BY status"
        )
        by_sev = await db.execute_fetchall(
            "SELECT severity, COUNT(*) as count FROM cases WHERE status = 'open' GROUP BY severity"
        )
        sla_breached = await db.execute_fetchall("""
            SELECT COUNT(*) as count FROM cases
            WHERE status = 'open'
              AND datetime(created_at, '+' || sla_hours || ' hours') < datetime('now')
        """)
        recent = await db.execute_fetchall("""
            SELECT case_id, title, severity, status, assigned_to, created_at
            FROM cases ORDER BY created_at DESC LIMIT 5
        """)
    return {
        "by_status": {r["status"]: r["count"] for r in by_status},
        "by_severity": {r["severity"]: r["count"] for r in by_sev},
        "sla_breached": sla_breached[0]["count"] if sla_breached else 0,
        "recent": [dict(r) for r in recent],
    }


@router.get("/{case_id}")
async def get_case(case_id: str, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        rows = await db.execute_fetchall("SELECT * FROM cases WHERE case_id = ?", (case_id,))
        if not rows:
            raise HTTPException(status_code=404, detail="Case not found")
        case = _deser(dict(rows[0]))

        # Fetch linked alerts
        alert_ids = case.get("alert_ids", [])
        if alert_ids:
            phs = ",".join("?" * len(alert_ids))
            alert_rows = await db.execute_fetchall(
                f"SELECT alert_id, rule_name, severity_label, status, risk_score FROM alerts WHERE alert_id IN ({phs})",
                alert_ids
            )
            case["alerts"] = [dict(r) for r in alert_rows]
        else:
            case["alerts"] = []

    # Compute SLA status
    created = datetime.fromisoformat(case["created_at"])
    sla_deadline = created.replace(hour=created.hour) if True else created
    from datetime import timedelta
    sla_deadline = created + timedelta(hours=case.get("sla_hours", 24))
    now = datetime.utcnow()
    remaining = (sla_deadline - now).total_seconds() / 3600
    case["sla_deadline"] = sla_deadline.isoformat()
    case["sla_remaining_hours"] = round(remaining, 2)
    case["sla_status"] = "breached" if remaining < 0 else ("at_risk" if remaining < 2 else "ok")
    return case


@router.patch("/{case_id}")
async def update_case(case_id: str, body: CaseUpdate, current_user=Depends(get_current_user)):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="Nothing to update")
    updates["updated_at"] = datetime.utcnow().isoformat()
    if body.status == "closed":
        updates["closed_at"] = datetime.utcnow().isoformat()

    set_clause = ", ".join(f"{k} = ?" for k in updates)
    async with await get_db() as db:
        await db.execute(f"UPDATE cases SET {set_clause} WHERE case_id = ?",
                         list(updates.values()) + [case_id])
        await db.commit()
    return {"status": "ok"}


@router.post("/{case_id}/notes")
async def add_note(case_id: str, body: NoteAdd, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        rows = await db.execute_fetchall("SELECT notes FROM cases WHERE case_id = ?", (case_id,))
        if not rows:
            raise HTTPException(status_code=404, detail="Case not found")
        notes = json.loads(rows[0]["notes"] or "[]")
        notes.append({
            "id": str(uuid.uuid4()),
            "author": current_user["username"],
            "text": body.text,
            "ts": datetime.utcnow().isoformat(),
        })
        await db.execute("UPDATE cases SET notes = ?, updated_at = ? WHERE case_id = ?",
                         (json.dumps(notes), datetime.utcnow().isoformat(), case_id))
        await db.commit()
    return {"status": "ok", "note_count": len(notes)}


@router.post("/{case_id}/checklist")
async def update_checklist(case_id: str, items: list[ChecklistItem], current_user=Depends(get_current_user)):
    async with await get_db() as db:
        await db.execute("UPDATE cases SET checklist = ?, updated_at = ? WHERE case_id = ?",
                         (json.dumps([i.model_dump() for i in items]),
                          datetime.utcnow().isoformat(), case_id))
        await db.commit()
    return {"status": "ok"}


@router.post("/{case_id}/close")
async def close_case(case_id: str, body: CaseUpdate, current_user=Depends(get_current_user)):
    now = datetime.utcnow().isoformat()
    async with await get_db() as db:
        await db.execute("""
            UPDATE cases SET status = 'closed', closed_at = ?, updated_at = ?, disposition = ?
            WHERE case_id = ?
        """, (now, now, body.disposition, case_id))
        await db.commit()
    return {"status": "closed", "closed_at": now}


def _deser(row: dict) -> dict:
    for field in ("alert_ids", "event_ids", "notes", "checklist", "tags", "mitre_technique_ids"):
        if isinstance(row.get(field), str):
            try:
                row[field] = json.loads(row[field])
            except Exception:
                row[field] = []
    return row
