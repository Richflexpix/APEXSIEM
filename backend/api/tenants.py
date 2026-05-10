"""
Multi-tenancy / MSSP Mode.
Each tenant has isolated rules, alerts, and events (tenant_id column).
Tenant admins can only see their own data.
Super-admins (role=mssp_admin) can see all tenants.
"""
from __future__ import annotations
import json
import logging
import uuid
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from api.auth import get_current_user, require_role
from storage.database import get_db

log = logging.getLogger("apex.tenants")
router = APIRouter()


class TenantCreate(BaseModel):
    name: str
    display_name: str
    max_events_per_day: int = 1_000_000
    retention_days: int = 90
    allowed_integrations: list[str] = []
    contact_email: Optional[str] = None


class TenantUpdate(BaseModel):
    display_name: Optional[str] = None
    max_events_per_day: Optional[int] = None
    retention_days: Optional[int] = None
    is_active: Optional[bool] = None
    contact_email: Optional[str] = None


@router.get("", summary="List all tenants (MSSP admin only)")
async def list_tenants(user=Depends(require_role("mssp_admin"))):
    async with await get_db() as db:
        rows = await db.execute_fetchall("SELECT * FROM tenants ORDER BY created_at DESC")
    tenants = []
    for r in rows:
        d = dict(r)
        for f in ("allowed_integrations", "extra"):
            if isinstance(d.get(f), str):
                try:
                    d[f] = json.loads(d[f])
                except Exception:
                    d[f] = []
        tenants.append(d)
    return {"tenants": tenants, "total": len(tenants)}


@router.post("", status_code=201, summary="Create tenant (MSSP admin only)")
async def create_tenant(req: TenantCreate, user=Depends(require_role("mssp_admin"))):
    tenant_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()

    async with await get_db() as db:
        # Check name uniqueness
        existing = await db.execute_fetchall(
            "SELECT tenant_id FROM tenants WHERE name = ?", (req.name,)
        )
        if existing:
            raise HTTPException(409, f"Tenant '{req.name}' already exists")

        await db.execute("""
            INSERT INTO tenants
            (tenant_id, name, display_name, max_events_per_day, retention_days,
             allowed_integrations, contact_email, is_active, created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,1,?,?)
        """, (
            tenant_id, req.name, req.display_name, req.max_events_per_day,
            req.retention_days, json.dumps(req.allowed_integrations),
            req.contact_email, now, now,
        ))
        await db.commit()

    return {"tenant_id": tenant_id, "name": req.name, "status": "created"}


@router.get("/{tenant_id}", summary="Get tenant details")
async def get_tenant(tenant_id: str, user=Depends(require_role("mssp_admin"))):
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
        )
    if not rows:
        raise HTTPException(404, "Tenant not found")
    return dict(rows[0])


@router.patch("/{tenant_id}", summary="Update tenant")
async def update_tenant(
    tenant_id: str, req: TenantUpdate, user=Depends(require_role("mssp_admin"))
):
    updates = {}
    if req.display_name is not None:
        updates["display_name"] = req.display_name
    if req.max_events_per_day is not None:
        updates["max_events_per_day"] = req.max_events_per_day
    if req.retention_days is not None:
        updates["retention_days"] = req.retention_days
    if req.is_active is not None:
        updates["is_active"] = int(req.is_active)
    if req.contact_email is not None:
        updates["contact_email"] = req.contact_email

    if not updates:
        raise HTTPException(400, "No updates provided")

    updates["updated_at"] = datetime.utcnow().isoformat()
    set_clause = ", ".join(f"{k} = ?" for k in updates)
    values = list(updates.values()) + [tenant_id]

    async with await get_db() as db:
        await db.execute(
            f"UPDATE tenants SET {set_clause} WHERE tenant_id = ?", values
        )
        await db.commit()

    return {"status": "updated", "tenant_id": tenant_id}


@router.delete("/{tenant_id}", summary="Delete tenant (irreversible)")
async def delete_tenant(tenant_id: str, user=Depends(require_role("mssp_admin"))):
    async with await get_db() as db:
        await db.execute("DELETE FROM tenants WHERE tenant_id = ?", (tenant_id,))
        await db.commit()
    return {"status": "deleted", "tenant_id": tenant_id}


@router.get("/{tenant_id}/stats", summary="Tenant event/alert statistics")
async def tenant_stats(tenant_id: str, hours: int = 24, user=Depends(require_role("mssp_admin"))):
    from datetime import timedelta
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()

    async with await get_db() as db:
        events = await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM events WHERE tenant_id = ? AND timestamp_utc > ?",
            (tenant_id, since)
        )
        alerts = await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM alerts WHERE tenant_id = ? AND first_seen > ?",
            (tenant_id, since)
        )
        open_alerts = await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM alerts WHERE tenant_id = ? AND status = 'open'",
            (tenant_id,)
        )

    return {
        "tenant_id": tenant_id,
        "period_hours": hours,
        "events": events[0]["c"] if events else 0,
        "alerts": alerts[0]["c"] if alerts else 0,
        "open_alerts": open_alerts[0]["c"] if open_alerts else 0,
    }
