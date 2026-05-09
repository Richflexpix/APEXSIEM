"""
Rule manager — loads Sigma rules from disk and database,
manages rule lifecycle, and handles alert deduplication/upsert.
"""
from __future__ import annotations
import asyncio
import json
import logging
import os
import uuid
from datetime import datetime
from typing import Optional

import yaml

from config import settings
from schema.unified_event import UnifiedEvent

log = logging.getLogger("apex.rules")

# Alert dedup window: same rule + same entity within N seconds = increment count
DEDUP_WINDOW_SECONDS = 300


class RuleManager:
    _instance: Optional["RuleManager"] = None

    def __init__(self):
        self._loaded = False

    @classmethod
    def get_instance(cls) -> "RuleManager":
        if cls._instance is None:
            cls._instance = RuleManager()
        return cls._instance

    async def load_all_rules(self) -> int:
        """Load all Sigma rules from RULES_DIR and the database."""
        from detection.sigma_engine import SigmaEngine
        engine = SigmaEngine.get_instance()
        count = 0

        # Load from filesystem
        rules_dir = settings.rules_dir
        if os.path.isdir(rules_dir):
            for root, _, files in os.walk(rules_dir):
                for fname in files:
                    if fname.endswith((".yml", ".yaml")):
                        path = os.path.join(root, fname)
                        try:
                            with open(path, encoding="utf-8") as f:
                                content = f.read()
                            rule = engine.load_rule_yaml(content)
                            if rule:
                                count += 1
                                await self._sync_rule_to_db(rule, content, path)
                        except Exception as e:
                            log.warning("Failed to load rule %s: %s", path, e)

        # Load from database (rules added via UI)
        count += await self._load_db_rules(engine)
        log.info("Loaded %d detection rules", count)
        self._loaded = True
        return count

    async def _sync_rule_to_db(self, rule, yaml_text: str, path: str) -> None:
        """Sync a file-based rule to the database for UI visibility."""
        from storage.database import get_db
        now = datetime.utcnow().isoformat()
        async with await get_db() as db:
            existing = await db.execute_fetchall(
                "SELECT rule_id FROM rules WHERE rule_id = ?", (rule.rule_id,)
            )
            if not existing:
                await db.execute("""
                    INSERT OR IGNORE INTO rules
                    (rule_id, name, description, severity, status, source, rule_yaml,
                     mitre_technique_ids, tags, created_at, updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    rule.rule_id, rule.name, rule.description, rule.level,
                    "production", "sigma", yaml_text,
                    json.dumps(rule.mitre_ids), json.dumps(rule.tags),
                    now, now,
                ))
                await db.commit()

    async def _load_db_rules(self, engine) -> int:
        """Load rules stored in the database (UI-created or UI-imported)."""
        from storage.database import get_db
        count = 0
        try:
            async with await get_db() as db:
                rows = await db.execute_fetchall(
                    "SELECT rule_id, rule_yaml FROM rules WHERE status = 'production' AND rule_yaml IS NOT NULL"
                )
                for row in rows:
                    try:
                        raw = yaml.safe_load(row["rule_yaml"])
                        if raw and engine.load_rule_dict(raw):
                            count += 1
                    except Exception:
                        pass
        except Exception as e:
            log.warning("Could not load DB rules: %s", e)
        return count

    @staticmethod
    async def upsert_alert(alert: dict, event: UnifiedEvent) -> None:
        """Dedup and upsert alert. Increments count if same rule+entity seen recently."""
        from storage.database import get_db
        from notifications.notifier import dispatch_alert

        entity = alert.get("entity", "")
        rule_id = alert["rule_id"]
        now = datetime.utcnow().isoformat()
        since = (datetime.utcnow().replace(second=0, microsecond=0)
                 .isoformat()[:16])  # minute-level window start

        async with await get_db() as db:
            # Check for existing open alert with same rule + entity in dedup window
            existing = await db.execute_fetchall("""
                SELECT alert_id, count, event_ids FROM alerts
                WHERE rule_id = ? AND entity = ? AND status = 'open'
                  AND last_seen > datetime('now', '-5 minutes')
                LIMIT 1
            """, (rule_id, entity))

            if existing:
                row = existing[0]
                event_ids = json.loads(row["event_ids"] or "[]")
                if event.event_id not in event_ids:
                    event_ids.append(event.event_id)
                await db.execute("""
                    UPDATE alerts SET count = count + 1, last_seen = ?, event_ids = ?
                    WHERE alert_id = ?
                """, (now, json.dumps(event_ids[-100:]), row["alert_id"]))
                await db.commit()
                return  # No new notification for deduped alert

            # New alert
            await db.execute("""
                INSERT INTO alerts
                (alert_id, rule_id, rule_name, severity, severity_label, title,
                 description, status, event_ids, entity, entity_type, src_ip,
                 dest_ip, host_name, user, mitre_technique_ids, kill_chain_stage,
                 risk_score, count, first_seen, last_seen, suppressed, tags, extra)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                alert["alert_id"], rule_id, alert["rule_name"],
                alert["severity"], alert["severity_label"],
                alert["title"], alert["description"],
                "open", alert["event_ids"],
                entity, alert["entity_type"],
                alert.get("src_ip"), alert.get("dest_ip"),
                alert.get("host_name"), alert.get("user"),
                alert["mitre_technique_ids"], alert.get("kill_chain_stage"),
                alert["risk_score"], 1,
                now, now, 0, alert["tags"], "{}",
            ))
            await db.execute("""
                UPDATE rules SET trigger_count = trigger_count + 1, last_triggered = ?
                WHERE rule_id = ?
            """, (now, rule_id))
            await db.commit()

        # Fire notification (async, non-blocking)
        asyncio.create_task(dispatch_alert(alert))
