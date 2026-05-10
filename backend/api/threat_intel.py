"""
Threat Intelligence API — TAXII/MISP feed management and IOC search.
"""
from __future__ import annotations
import json
import logging
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel

from api.auth import get_current_user, require_role
from storage.database import get_db

log = logging.getLogger("apex.api.threat_intel")
router = APIRouter()


class TaxiiImportRequest(BaseModel):
    url: str
    api_root: str = "api1"
    collection_id: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    api_key: Optional[str] = None
    added_after: Optional[str] = None


class MISPImportRequest(BaseModel):
    url: str
    api_key: str
    days: int = 7
    verify_ssl: bool = True


class ManualIOCRequest(BaseModel):
    type: str  # ip, domain, md5, sha256, url, email
    value: str
    source: str = "manual"
    confidence: int = 80
    severity: str = "medium"
    description: str = ""
    tags: list[str] = []
    expires_at: Optional[str] = None


@router.get("/iocs", summary="Search IOCs")
async def search_iocs(
    q: Optional[str] = None,
    type: Optional[str] = None,
    source: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    user=Depends(get_current_user),
):
    where = ["1=1"]
    params: list = []

    if q:
        where.append("(value LIKE ? OR description LIKE ?)")
        params.extend([f"%{q}%", f"%{q}%"])
    if type:
        where.append("type = ?")
        params.append(type)
    if source:
        where.append("source LIKE ?")
        params.append(f"%{source}%")
    if severity:
        where.append("severity = ?")
        params.append(severity)

    sql = f"SELECT * FROM ioc_feed WHERE {' AND '.join(where)} ORDER BY last_seen DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    async with await get_db() as db:
        rows = await db.execute_fetchall(sql, params)
        total_rows = await db.execute_fetchall(
            f"SELECT COUNT(*) as c FROM ioc_feed WHERE {' AND '.join(where)}",
            params[:-2]
        )

    iocs = []
    for r in rows:
        d = dict(r)
        if isinstance(d.get("tags"), str):
            try:
                d["tags"] = json.loads(d["tags"])
            except Exception:
                d["tags"] = []
        iocs.append(d)

    return {
        "items": iocs,
        "total": total_rows[0]["c"] if total_rows else 0,
        "limit": limit,
        "offset": offset,
    }


@router.post("/iocs", summary="Add manual IOC", status_code=201)
async def add_ioc(req: ManualIOCRequest, user=Depends(require_role("analyst"))):
    import uuid
    now = datetime.utcnow().isoformat()
    ioc_id = str(uuid.uuid4())

    async with await get_db() as db:
        await db.execute("""
            INSERT OR REPLACE INTO ioc_feed
            (ioc_id, type, value, source, confidence, severity,
             description, tags, first_seen, last_seen, expires_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (
            ioc_id, req.type, req.value, req.source, req.confidence, req.severity,
            req.description, json.dumps(req.tags), now, now, req.expires_at,
        ))
        await db.commit()

    return {"ioc_id": ioc_id, "status": "created"}


@router.delete("/iocs/{ioc_id}", summary="Delete IOC")
async def delete_ioc(ioc_id: str, user=Depends(require_role("analyst"))):
    async with await get_db() as db:
        await db.execute("DELETE FROM ioc_feed WHERE ioc_id = ?", (ioc_id,))
        await db.commit()
    return {"status": "deleted"}


@router.post("/import/taxii", summary="Import from TAXII 2.1 server")
async def import_taxii(
    req: TaxiiImportRequest,
    background_tasks: BackgroundTasks,
    user=Depends(require_role("analyst")),
):
    from enrichment.taxii import import_taxii_feed

    async def _do_import():
        try:
            result = await import_taxii_feed(
                url=req.url,
                api_root=req.api_root,
                collection_id=req.collection_id,
                username=req.username,
                password=req.password,
                api_key=req.api_key,
                added_after=req.added_after,
            )
            log.info("TAXII import completed: %s", result)
        except Exception as e:
            log.error("TAXII import failed: %s", e)

    background_tasks.add_task(_do_import)
    return {"status": "import_started", "source": req.url}


@router.post("/import/misp", summary="Import from MISP instance")
async def import_misp(
    req: MISPImportRequest,
    background_tasks: BackgroundTasks,
    user=Depends(require_role("analyst")),
):
    from enrichment.taxii import import_misp_feed

    async def _do_import():
        try:
            result = await import_misp_feed(
                url=req.url,
                api_key=req.api_key,
                days=req.days,
                verify_ssl=req.verify_ssl,
            )
            log.info("MISP import completed: %s", result)
        except Exception as e:
            log.error("MISP import failed: %s", e)

    background_tasks.add_task(_do_import)
    return {"status": "import_started", "source": req.url}


@router.get("/stats", summary="IOC feed statistics")
async def ioc_stats(user=Depends(get_current_user)):
    async with await get_db() as db:
        total = await db.execute_fetchall("SELECT COUNT(*) as c FROM ioc_feed")
        by_type = await db.execute_fetchall(
            "SELECT type, COUNT(*) as c FROM ioc_feed GROUP BY type ORDER BY c DESC"
        )
        by_source = await db.execute_fetchall(
            "SELECT source, COUNT(*) as c FROM ioc_feed GROUP BY source ORDER BY c DESC LIMIT 10"
        )
        by_severity = await db.execute_fetchall(
            "SELECT severity, COUNT(*) as c FROM ioc_feed GROUP BY severity"
        )

    return {
        "total_iocs": total[0]["c"] if total else 0,
        "by_type": [dict(r) for r in by_type],
        "by_source": [dict(r) for r in by_source],
        "by_severity": [dict(r) for r in by_severity],
    }
