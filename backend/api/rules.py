"""Detection rules API — CRUD, import, test, and lifecycle management."""
from __future__ import annotations
import json
import uuid
from datetime import datetime
from typing import Optional

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from api.auth import get_current_user, require_role
from storage.database import get_db

router = APIRouter()


class RuleCreate(BaseModel):
    name: str
    description: Optional[str] = ""
    severity: str = "medium"
    rule_yaml: str
    status: str = "draft"


class RuleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    rule_yaml: Optional[str] = None


class RuleTest(BaseModel):
    rule_yaml: str
    test_event: dict


@router.get("/")
async def list_rules(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    current_user=Depends(get_current_user),
):
    where = ["1=1"]
    params: list = []
    if status:
        where.append("status = ?"); params.append(status)
    if severity:
        where.append("severity = ?"); params.append(severity)
    if search:
        where.append("(name LIKE ? OR description LIKE ? OR tags LIKE ?)")
        params.extend([f"%{search}%"] * 3)

    sql = f"""SELECT rule_id, name, description, severity, status, source,
              mitre_technique_ids, tags, false_positive_rate, trigger_count, last_triggered,
              created_at, updated_at
              FROM rules WHERE {' AND '.join(where)}
              ORDER BY trigger_count DESC, name LIMIT ? OFFSET ?"""
    params.extend([limit, offset])

    async with await get_db() as db:
        rows = await db.execute_fetchall(sql, params)
        total_rows = await db.execute_fetchall(
            f"SELECT COUNT(*) as c FROM rules WHERE {' AND '.join(where)}", params[:-2]
        )
        total = total_rows[0]["c"] if total_rows else 0

    rules = []
    for r in rows:
        d = dict(r)
        for f in ("mitre_technique_ids", "tags"):
            if isinstance(d.get(f), str):
                try:
                    d[f] = json.loads(d[f])
                except Exception:
                    d[f] = []
        rules.append(d)
    return {"total": total, "rules": rules}


@router.get("/stats")
async def rule_stats(current_user=Depends(get_current_user)):
    async with await get_db() as db:
        by_status = await db.execute_fetchall(
            "SELECT status, COUNT(*) as count FROM rules GROUP BY status"
        )
        by_severity = await db.execute_fetchall(
            "SELECT severity, COUNT(*) as count FROM rules GROUP BY severity"
        )
        top_triggered = await db.execute_fetchall("""
            SELECT name, trigger_count, last_triggered FROM rules
            WHERE trigger_count > 0 ORDER BY trigger_count DESC LIMIT 10
        """)
    return {
        "by_status": {r["status"]: r["count"] for r in by_status},
        "by_severity": {r["severity"]: r["count"] for r in by_severity},
        "top_triggered": [dict(r) for r in top_triggered],
    }


@router.get("/{rule_id}")
async def get_rule(rule_id: str, current_user=Depends(get_current_user)):
    async with await get_db() as db:
        rows = await db.execute_fetchall("SELECT * FROM rules WHERE rule_id = ?", (rule_id,))
        if not rows:
            raise HTTPException(status_code=404, detail="Rule not found")
        rule = dict(rows[0])
    for f in ("mitre_technique_ids", "tags"):
        if isinstance(rule.get(f), str):
            try:
                rule[f] = json.loads(rule[f])
            except Exception:
                rule[f] = []
    return rule


@router.post("/", status_code=201)
async def create_rule(body: RuleCreate, current_user=Depends(require_role("admin", "analyst"))):
    # Validate YAML
    try:
        raw = yaml.safe_load(body.rule_yaml)
        if not isinstance(raw, dict):
            raise ValueError("Rule YAML must be a mapping")
        if "detection" not in raw:
            raise ValueError("Rule must contain a 'detection' section")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid rule YAML: {e}")

    rule_id = raw.get("id") or str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    tags = raw.get("tags", [])
    mitre_ids = [t for t in tags if t.startswith("attack.t")]

    async with await get_db() as db:
        await db.execute("""
            INSERT OR REPLACE INTO rules
            (rule_id, name, description, severity, status, source, rule_yaml,
             mitre_technique_ids, tags, created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (rule_id, body.name, body.description, body.severity, body.status,
              "custom", body.rule_yaml, json.dumps(mitre_ids), json.dumps(tags), now, now))
        await db.commit()

    # Load into engine if status=production
    if body.status == "production":
        from detection.sigma_engine import SigmaEngine
        SigmaEngine.get_instance().load_rule_yaml(body.rule_yaml)

    return {"rule_id": rule_id, "status": "created"}


@router.patch("/{rule_id}")
async def update_rule(rule_id: str, body: RuleUpdate, current_user=Depends(require_role("admin", "analyst"))):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="Nothing to update")
    updates["updated_at"] = datetime.utcnow().isoformat()

    if "rule_yaml" in updates:
        try:
            yaml.safe_load(updates["rule_yaml"])
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid YAML: {e}")

    set_clause = ", ".join(f"{k} = ?" for k in updates)
    async with await get_db() as db:
        await db.execute(f"UPDATE rules SET {set_clause} WHERE rule_id = ?",
                         list(updates.values()) + [rule_id])
        await db.commit()

    # Reload in engine if status changed to/from production
    if updates.get("status") == "production" or "rule_yaml" in updates:
        from detection.sigma_engine import SigmaEngine
        engine = SigmaEngine.get_instance()
        engine.remove_rule(rule_id)
        async with await get_db() as db:
            rows = await db.execute_fetchall(
                "SELECT rule_yaml, status FROM rules WHERE rule_id = ?", (rule_id,)
            )
        if rows and rows[0]["status"] == "production" and rows[0]["rule_yaml"]:
            engine.load_rule_yaml(rows[0]["rule_yaml"])
    elif updates.get("status") != "production":
        from detection.sigma_engine import SigmaEngine
        SigmaEngine.get_instance().remove_rule(rule_id)

    return {"status": "ok"}


@router.delete("/{rule_id}")
async def delete_rule(rule_id: str, current_user=Depends(require_role("admin"))):
    from detection.sigma_engine import SigmaEngine
    SigmaEngine.get_instance().remove_rule(rule_id)
    async with await get_db() as db:
        await db.execute("DELETE FROM rules WHERE rule_id = ?", (rule_id,))
        await db.commit()
    return {"status": "deleted"}


@router.post("/test")
async def test_rule(body: RuleTest, current_user=Depends(get_current_user)):
    """Test a Sigma rule against a sample event without storing anything."""
    from detection.sigma_engine import _compile_rule, _evaluate_condition
    from ingestion.parsers import ALL_PARSERS
    from ingestion.decoder import detect_and_parse

    try:
        raw = yaml.safe_load(body.rule_yaml)
        rule = _compile_rule(raw)
        if not rule:
            raise HTTPException(status_code=400, detail="Failed to compile rule")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Rule parse error: {e}")

    # Parse the test event
    decoded_list = detect_and_parse(json.dumps(body.test_event))
    event = None
    for decoded in decoded_list:
        for parser in ALL_PARSERS:
            if parser.can_parse(decoded):
                event = parser.parse(decoded)
                if event:
                    break
        if event:
            break

    if not event:
        from schema.unified_event import UnifiedEvent
        event = UnifiedEvent()
        event.extra = body.test_event

    matched = _evaluate_condition(event, rule.detection)
    return {
        "matched": matched,
        "rule_name": rule.name,
        "rule_level": rule.level,
        "parsed_event": event.to_dict(),
    }


@router.post("/import-sigma")
async def import_sigma_yaml(body: RuleCreate, current_user=Depends(require_role("admin", "analyst"))):
    """Bulk import — body.rule_yaml may contain multiple YAML documents separated by ---"""
    docs = [d.strip() for d in body.rule_yaml.split("---") if d.strip()]
    imported, failed = 0, []
    for doc in docs:
        try:
            raw = yaml.safe_load(doc)
            if not isinstance(raw, dict) or "detection" not in raw:
                continue
            rule_id = raw.get("id") or str(uuid.uuid4())
            now = datetime.utcnow().isoformat()
            tags = raw.get("tags", [])
            async with await get_db() as db:
                await db.execute("""
                    INSERT OR REPLACE INTO rules
                    (rule_id, name, description, severity, status, source, rule_yaml,
                     mitre_technique_ids, tags, created_at, updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (rule_id, raw.get("title", "Unnamed"), raw.get("description", ""),
                      raw.get("level", "medium"), "production", "sigma", doc,
                      json.dumps([t for t in tags if t.startswith("attack.t")]),
                      json.dumps(tags), now, now))
                await db.commit()
            from detection.sigma_engine import SigmaEngine
            SigmaEngine.get_instance().load_rule_yaml(doc)
            imported += 1
        except Exception as e:
            failed.append(str(e))
    return {"imported": imported, "failed": len(failed), "errors": failed[:5]}
