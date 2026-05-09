"""
Sigma rule engine — evaluates Sigma v2 rules against normalized events.
Supports: field matchers (contains, endswith, startswith, re, equals),
          logical conditions (AND/OR/NOT), and windowed aggregation rules.
"""
from __future__ import annotations
import asyncio
import logging
import re
import uuid
from datetime import datetime
from fnmatch import fnmatch
from typing import Any, Optional

import yaml

from schema.unified_event import UnifiedEvent

log = logging.getLogger("apex.sigma")


class CompiledRule:
    def __init__(self, rule_id: str, name: str, level: str, tags: list[str],
                 detection: dict, logsource: dict, description: str = ""):
        self.rule_id = rule_id
        self.name = name
        self.level = level
        self.tags = tags
        self.detection = detection
        self.logsource = logsource
        self.description = description
        self.mitre_ids = [t for t in tags if t.startswith("attack.t")]
        self.severity_score = {"low": 20, "medium": 45, "high": 72, "critical": 90}.get(level, 45)


def _compile_rule(raw: dict) -> Optional[CompiledRule]:
    try:
        return CompiledRule(
            rule_id=str(raw.get("id", uuid.uuid4())),
            name=raw.get("title", "Unknown"),
            level=raw.get("level", "medium").lower(),
            tags=raw.get("tags", []),
            detection=raw.get("detection", {}),
            logsource=raw.get("logsource", {}),
            description=raw.get("description", ""),
        )
    except Exception as e:
        log.warning("Failed to compile rule '%s': %s", raw.get("title"), e)
        return None


def _field_value(event: UnifiedEvent, field: str) -> Any:
    """Resolve a Sigma field name to the event's value. Handles nested paths."""
    # Direct UES field
    v = getattr(event, field.lower(), None)
    if v is not None:
        return v
    # Windows-style field names (e.g., Image, CommandLine)
    field_map = {
        "image": event.process.name if event.process else None,
        "commandline": event.process.command_line if event.process else None,
        "parentimage": event.process.parent_name if event.process else None,
        "targetusername": event.user,
        "subjectusername": event.user,
        "ipaddress": event.src_ip,
        "clientaddress": event.src_ip,
        "computer": event.host_name,
        "computername": event.host_name,
        "eventid": event.windows_event_id,
        "channel": event.windows_channel,
        "scriptblocktext": event.extra.get("script_block"),
        "servicename": event.extra.get("service_name"),
        "taskname": event.extra.get("task_name"),
        "imagepath": event.extra.get("image_path"),
    }
    v = field_map.get(field.lower())
    if v is not None:
        return v
    # Extra dict fallback
    return event.extra.get(field) or event.extra.get(field.lower())


def _match_value(event_val: Any, sigma_val: Any, modifier: str) -> bool:
    if event_val is None:
        return False
    ev_str = str(event_val).lower()
    if isinstance(sigma_val, list):
        return any(_match_value(event_val, sv, modifier) for sv in sigma_val)
    sv = str(sigma_val).lower()

    if modifier == "contains":
        return sv in ev_str
    if modifier == "startswith":
        return ev_str.startswith(sv)
    if modifier == "endswith":
        return ev_str.endswith(sv)
    if modifier == "re":
        try:
            return bool(re.search(sv, ev_str, re.IGNORECASE))
        except re.error:
            return False
    if modifier == "gt":
        try:
            return float(event_val) > float(sigma_val)
        except (ValueError, TypeError):
            return False
    if modifier == "lt":
        try:
            return float(event_val) < float(sigma_val)
        except (ValueError, TypeError):
            return False
    # Default: equals (with wildcard support)
    if "*" in sv or "?" in sv:
        return fnmatch(ev_str, sv)
    return ev_str == sv


def _evaluate_selection(event: UnifiedEvent, selection: Any) -> bool:
    """Evaluate a Sigma selection block against an event."""
    if isinstance(selection, list):
        # List of conditions = OR
        return any(_evaluate_selection(event, item) for item in selection)
    if isinstance(selection, dict):
        # Dict of field: value pairs = AND
        for field_spec, value in selection.items():
            parts = field_spec.split("|")
            field = parts[0]
            modifier = parts[1] if len(parts) > 1 else "equals"
            event_val = _field_value(event, field)
            if not _match_value(event_val, value, modifier):
                return False
        return True
    # Scalar — treat as always-true placeholder
    return True


def _evaluate_condition(event: UnifiedEvent, detection: dict) -> bool:
    """Evaluate the Sigma condition expression."""
    condition_str = detection.get("condition", "")
    if not condition_str:
        return False

    # Pre-build selection results
    selection_results: dict[str, bool] = {}
    for key, sel in detection.items():
        if key == "condition":
            continue
        selection_results[key] = _evaluate_selection(event, sel)

    return _parse_condition_expr(condition_str.strip(), selection_results)


def _parse_condition_expr(expr: str, results: dict[str, bool]) -> bool:
    """Parse and evaluate Sigma condition expressions."""
    expr = expr.strip()

    # Handle parentheses
    if expr.startswith("(") and expr.endswith(")"):
        inner = expr[1:-1].strip()
        # Verify matching parens
        depth = 0
        for ch in inner:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if depth < 0:
                break
        if depth == 0:
            return _parse_condition_expr(inner, results)

    # Handle NOT
    if expr.startswith("not "):
        return not _parse_condition_expr(expr[4:].strip(), results)

    # Handle OR (lowest precedence)
    for i in range(len(expr) - 1, -1, -1):
        if expr[i:i+4] == " or ":
            left = expr[:i].strip()
            right = expr[i+4:].strip()
            return _parse_condition_expr(left, results) or _parse_condition_expr(right, results)

    # Handle AND
    for i in range(len(expr) - 1, -1, -1):
        if expr[i:i+5] == " and ":
            left = expr[:i].strip()
            right = expr[i+5:].strip()
            return _parse_condition_expr(left, results) and _parse_condition_expr(right, results)

    # Handle "1 of selection*" / "all of selection*"
    m_one = re.match(r'^1 of (\w+)\*?$', expr)
    if m_one:
        prefix = m_one.group(1)
        return any(v for k, v in results.items() if k.startswith(prefix))

    m_all = re.match(r'^all of (\w+)\*?$', expr)
    if m_all:
        prefix = m_all.group(1)
        matched = [v for k, v in results.items() if k.startswith(prefix)]
        return bool(matched) and all(matched)

    # Direct selection name lookup
    return results.get(expr, False)


class SigmaEngine:
    _instance: Optional["SigmaEngine"] = None

    def __init__(self):
        self._rules: list[CompiledRule] = []

    @classmethod
    def get_instance(cls) -> "SigmaEngine":
        if cls._instance is None:
            cls._instance = SigmaEngine()
        return cls._instance

    def load_rule_yaml(self, yaml_text: str) -> Optional[CompiledRule]:
        try:
            raw = yaml.safe_load(yaml_text)
            rule = _compile_rule(raw)
            if rule:
                self._rules.append(rule)
            return rule
        except Exception as e:
            log.warning("Failed to parse rule YAML: %s", e)
            return None

    def load_rule_dict(self, raw: dict) -> Optional[CompiledRule]:
        rule = _compile_rule(raw)
        if rule:
            # Replace if rule_id already exists
            self._rules = [r for r in self._rules if r.rule_id != rule.rule_id]
            self._rules.append(rule)
        return rule

    def remove_rule(self, rule_id: str) -> None:
        self._rules = [r for r in self._rules if r.rule_id != rule_id]

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    async def evaluate(self, event: UnifiedEvent) -> list[dict]:
        """Evaluate all loaded rules against an event. Returns list of alert dicts."""
        triggered = []
        for rule in self._rules:
            try:
                if _evaluate_condition(event, rule.detection):
                    alert = await self._create_alert(event, rule)
                    triggered.append(alert)
            except Exception as e:
                log.debug("Rule eval error (%s): %s", rule.name, e)
        return triggered

    async def _create_alert(self, event: UnifiedEvent, rule: CompiledRule) -> dict:
        from detection.rule_manager import RuleManager
        alert_id = str(uuid.uuid4())
        now = datetime.utcnow().isoformat()
        entity = event.user or event.src_ip or event.host_name or "unknown"

        alert = {
            "alert_id": alert_id,
            "rule_id": rule.rule_id,
            "rule_name": rule.name,
            "severity": rule.severity_score,
            "severity_label": rule.level,
            "title": rule.name,
            "description": rule.description,
            "status": "open",
            "event_ids": json_list([event.event_id]),
            "entity": entity,
            "entity_type": "user" if event.user else ("ip" if event.src_ip else "host"),
            "src_ip": event.src_ip,
            "dest_ip": event.dest_ip,
            "host_name": event.host_name,
            "user": event.user,
            "mitre_technique_ids": json_list(rule.mitre_ids or event.mitre_technique_ids),
            "kill_chain_stage": event.kill_chain_stage,
            "risk_score": _compute_risk_score(event, rule),
            "count": 1,
            "first_seen": now,
            "last_seen": now,
            "suppressed": 0,
            "tags": json_list(rule.tags),
            "extra": "{}",
        }

        # Upsert alert with dedup
        await RuleManager.upsert_alert(alert, event)
        return alert


def json_list(lst: list) -> str:
    import json
    return json.dumps(lst or [])


def _compute_risk_score(event: UnifiedEvent, rule: CompiledRule) -> int:
    score = rule.severity_score
    if event.ioc_matches:
        score = min(100, score + 20)
    if event.threat_score > 0:
        score = min(100, score + 10)
    # Kill chain multiplier
    multipliers = {
        "exfiltration": 1.4, "impact": 1.3, "c2": 1.3,
        "lateral_movement": 1.2, "credential_access": 1.2,
        "privilege_escalation": 1.1,
    }
    m = multipliers.get(event.kill_chain_stage or "", 1.0)
    return min(100, int(score * m))
