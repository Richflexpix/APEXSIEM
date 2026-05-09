"""
Generic JSON parser — handles any well-formed JSON log that doesn't
match a more specific parser. Maps common field names to UES fields.
"""
from __future__ import annotations
from typing import Optional
from datetime import datetime
from schema.unified_event import UnifiedEvent
from .base import BaseParser

# Field name aliases — maps common variants to UES field name
FIELD_ALIASES = {
    "timestamp_utc": ["timestamp", "@timestamp", "time", "ts", "date", "event_time", "created_at"],
    "host_name":     ["host", "hostname", "computer", "device", "machine", "server"],
    "src_ip":        ["src_ip", "source_ip", "src", "client_ip", "remote_addr", "srcip", "src_address"],
    "dest_ip":       ["dest_ip", "dst_ip", "destination_ip", "dst", "server_ip", "dstip"],
    "user":          ["user", "username", "user_name", "account", "actor", "subject_user"],
    "user_domain":   ["domain", "user_domain", "realm"],
    "event_type":    ["event_type", "type", "category", "event_category", "log_type"],
    "action":        ["action", "event_action", "operation", "verb"],
    "outcome":       ["outcome", "result", "status", "success"],
    "severity":      ["severity", "level", "priority", "risk_level"],
    "http_method":   ["method", "http_method", "verb"],
    "http_url":      ["url", "uri", "path", "http_url", "request_url"],
    "http_status_code": ["status_code", "response_code", "http_status", "status"],
    "http_user_agent": ["user_agent", "useragent", "ua", "http_user_agent"],
    "process_name":  ["process", "process_name", "image", "exe", "executable"],
    "message":       ["message", "msg", "log_message", "description", "text"],
}

OUTCOME_NORMALIZE = {
    "true": "success", "success": "success", "allow": "success",
    "allowed": "success", "pass": "success", "1": "success",
    "false": "failure", "fail": "failure", "failure": "failure",
    "deny": "failure", "denied": "failure", "block": "failure",
    "blocked": "failure", "reject": "failure", "0": "failure",
}


class GenericJsonParser(BaseParser):
    name = "generic_json"
    source_type = "generic"

    def can_parse(self, decoded: dict) -> bool:
        return decoded.get("_format") in ("json", "plain") and bool(decoded)

    def parse(self, decoded: dict) -> Optional[UnifiedEvent]:
        ev = UnifiedEvent()
        ev.log_source = self.name
        ev.log_source_type = self.source_type
        ev.raw_log = decoded.get("_raw", str(decoded))[:2048]

        # Map aliased fields
        for ues_field, aliases in FIELD_ALIASES.items():
            for alias in aliases:
                val = decoded.get(alias)
                if val is not None:
                    if ues_field == "timestamp_utc":
                        ev.timestamp_utc = _parse_ts(str(val))
                    elif ues_field == "outcome":
                        ev.outcome = OUTCOME_NORMALIZE.get(str(val).lower(), str(val))
                    elif ues_field == "severity":
                        ev.set_severity(_parse_severity(val))
                    elif ues_field == "http_status_code":
                        try:
                            ev.http_status_code = int(val)
                        except (ValueError, TypeError):
                            pass
                    else:
                        setattr(ev, ues_field, str(val)[:512] if val else None)
                    break

        # Set message in extra if present
        msg = decoded.get("message") or decoded.get("msg") or ""
        if msg:
            ev.extra["message"] = str(msg)[:512]

        # Copy unrecognized fields to extra
        known_aliases = {a for aliases in FIELD_ALIASES.values() for a in aliases}
        known_aliases.update(("_format", "_raw"))
        for k, v in decoded.items():
            if k not in known_aliases and not k.startswith("_"):
                ev.extra[k] = v

        return ev


def _parse_ts(s: str) -> datetime:
    if not s:
        return datetime.utcnow()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(s[:26].strip(), fmt)
        except ValueError:
            continue
    return datetime.utcnow()


def _parse_severity(val) -> int:
    if isinstance(val, (int, float)):
        v = int(val)
        if 0 <= v <= 100:
            return v
        # syslog severity 0-7 (0=emerg, 7=debug)
        if 0 <= v <= 7:
            return max(0, (7 - v) * 14)
    label_map = {
        "critical": 90, "crit": 90, "high": 70, "medium": 40,
        "med": 40, "low": 15, "info": 5, "informational": 5,
        "debug": 2, "warning": 30, "warn": 30, "error": 50,
    }
    return label_map.get(str(val).lower().strip(), 10)
