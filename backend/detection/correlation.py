"""
Multi-stage correlation engine.
Detects attack chains that span multiple events over time.
"""
from __future__ import annotations
import asyncio
import json
import logging
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from schema.unified_event import UnifiedEvent

log = logging.getLogger("apex.correlation")

# In-memory state: entity → stage → last seen timestamp
# Format: {entity: {chain_id: {stage: timestamp}}}
_chain_state: dict[str, dict[str, dict[str, datetime]]] = defaultdict(lambda: defaultdict(dict))


CHAINS = [
    {
        "id": "brute_force_success",
        "name": "Brute Force followed by Successful Login",
        "description": "Repeated authentication failures followed by a success — possible credential stuffing.",
        "severity": "high",
        "risk_score": 75,
        "window_minutes": 30,
        "mitre": ["T1110", "T1078"],
        "stages": ["auth_failure", "auth_success"],
        "kill_chain": "credential_access",
    },
    {
        "id": "lateral_movement_chain",
        "name": "Authentication Success → Remote Process Execution",
        "description": "Successful authentication immediately followed by remote process creation — possible lateral movement.",
        "severity": "high",
        "risk_score": 80,
        "window_minutes": 60,
        "mitre": ["T1021", "T1047"],
        "stages": ["auth_success", "process_creation"],
        "kill_chain": "lateral_movement",
    },
    {
        "id": "persistence_install",
        "name": "Service or Scheduled Task Creation after Execution",
        "description": "Process execution followed by service/task creation — possible persistence establishment.",
        "severity": "high",
        "risk_score": 78,
        "window_minutes": 120,
        "mitre": ["T1053", "T1543"],
        "stages": ["process_creation", "persistence"],
        "kill_chain": "persistence",
    },
    {
        "id": "defense_evasion_log_clear",
        "name": "Execution followed by Log Clearing",
        "description": "Process execution followed by audit log clearing — attacker covering tracks.",
        "severity": "critical",
        "risk_score": 92,
        "window_minutes": 30,
        "mitre": ["T1070"],
        "stages": ["process_creation", "log_cleared"],
        "kill_chain": "defense_evasion",
    },
    {
        "id": "account_created_then_added",
        "name": "Account Creation followed by Group Membership Addition",
        "description": "New account created and immediately added to privileged group — possible backdoor account.",
        "severity": "critical",
        "risk_score": 88,
        "window_minutes": 60,
        "mitre": ["T1136", "T1098"],
        "stages": ["account_created", "group_modified"],
        "kill_chain": "persistence",
    },
]


def _get_stage(event: UnifiedEvent) -> Optional[str]:
    """Map an event to a correlation stage label."""
    if event.event_type == "authentication":
        if event.outcome == "failure":
            return "auth_failure"
        if event.outcome == "success":
            return "auth_success"
    if event.event_type == "process_creation":
        return "process_creation"
    if event.event_type in ("scheduled_task", "service_control"):
        return "persistence"
    if event.action == "audit_log_cleared":
        return "log_cleared"
    if event.event_type == "account_management":
        if "created" in (event.action or ""):
            return "account_created"
        if event.windows_event_id in (4728, 4732, 4756):
            return "group_modified"
    if event.kill_chain_stage == "exfiltration":
        return "exfiltration"
    return None


async def correlate(event: UnifiedEvent) -> list[dict]:
    """Check if this event completes or advances any correlation chain."""
    stage = _get_stage(event)
    if not stage:
        return []

    entity = event.user or event.src_ip or event.host_name or "unknown"
    now = datetime.utcnow()
    fired = []

    for chain in CHAINS:
        stages = chain["stages"]
        window = timedelta(minutes=chain["window_minutes"])
        entity_state = _chain_state[entity][chain["id"]]

        # Check if this stage is the next expected in the chain
        stage_idx = stages.index(stage) if stage in stages else -1
        if stage_idx < 0:
            continue

        if stage_idx == 0:
            # First stage — record timestamp
            entity_state[stage] = now
            continue

        # Non-first stage — check all previous stages occurred within window
        all_prev_seen = True
        for prev_stage in stages[:stage_idx]:
            prev_ts = entity_state.get(prev_stage)
            if not prev_ts or (now - prev_ts) > window:
                all_prev_seen = False
                break

        if all_prev_seen:
            entity_state[stage] = now
            # Chain complete!
            if stage_idx == len(stages) - 1:
                alert = await _fire_chain_alert(chain, entity, event)
                if alert:
                    fired.append(alert)
                # Reset chain state
                _chain_state[entity][chain["id"]] = {}

    # Cleanup old state periodically
    _cleanup_old_state()
    return fired


async def _fire_chain_alert(chain: dict, entity: str, trigger_event: UnifiedEvent) -> Optional[dict]:
    from storage.database import get_db
    from notifications.notifier import dispatch_alert
    now = datetime.utcnow().isoformat()
    alert_id = str(uuid.uuid4())

    alert = {
        "alert_id": alert_id,
        "rule_id": f"correlation:{chain['id']}",
        "rule_name": chain["name"],
        "severity": {"low": 20, "medium": 45, "high": 72, "critical": 90}.get(chain["severity"], 72),
        "severity_label": chain["severity"],
        "title": chain["name"],
        "description": chain["description"],
        "status": "open",
        "event_ids": json.dumps([trigger_event.event_id]),
        "entity": entity,
        "entity_type": "user" if trigger_event.user else ("ip" if trigger_event.src_ip else "host"),
        "src_ip": trigger_event.src_ip,
        "dest_ip": trigger_event.dest_ip,
        "host_name": trigger_event.host_name,
        "user": trigger_event.user,
        "mitre_technique_ids": json.dumps(chain.get("mitre", [])),
        "kill_chain_stage": chain.get("kill_chain"),
        "risk_score": chain["risk_score"],
        "count": 1,
        "first_seen": now,
        "last_seen": now,
        "suppressed": 0,
        "tags": json.dumps(["correlation", chain["id"]]),
        "extra": json.dumps({"chain_id": chain["id"]}),
    }

    async with await get_db() as db:
        await db.execute("""
            INSERT INTO alerts
            (alert_id, rule_id, rule_name, severity, severity_label, title,
             description, status, event_ids, entity, entity_type, src_ip,
             dest_ip, host_name, user, mitre_technique_ids, kill_chain_stage,
             risk_score, count, first_seen, last_seen, suppressed, tags, extra)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, tuple(alert.values()))
        await db.commit()

    log.info("Correlation chain fired: %s for entity %s", chain["name"], entity)
    asyncio.create_task(dispatch_alert(alert))
    return alert


def _cleanup_old_state() -> None:
    """Remove chain state older than max window (24h)."""
    cutoff = datetime.utcnow() - timedelta(hours=24)
    for entity in list(_chain_state.keys()):
        for chain_id in list(_chain_state[entity].keys()):
            stage_map = _chain_state[entity][chain_id]
            old_stages = [s for s, ts in stage_map.items() if ts < cutoff]
            for s in old_stages:
                del stage_map[s]
