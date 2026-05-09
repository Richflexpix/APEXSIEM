"""nginx / Apache / IIS access and error log parser."""
from __future__ import annotations
import re
from typing import Optional
from datetime import datetime
from schema.unified_event import UnifiedEvent
from .base import BaseParser

# Combined log format
_NGINX_ACCESS = re.compile(
    r'([\d.]+) - (\S+) \[([^\]]+)\] "([A-Z]+) ([^"]+) HTTP/[\d.]+" (\d+) (\d+)'
    r'(?: "([^"]*)" "([^"]*)")?'
)
_NGINX_ERROR = re.compile(
    r'(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (\d+)#\d+: (.+)'
)

SUSPICIOUS_PATHS = {
    "/etc/passwd", "/etc/shadow", "../../", "%2e%2e", "union+select",
    "select+from", "<script", "javascript:", "eval(", "base64_decode",
    "/wp-admin", "/phpmyadmin", "/.env", "/.git", "/actuator",
    "/admin", "cmd.exe", "/shell", "webshell", ".php?cmd=",
}

SCANNER_UAS = {"sqlmap", "nikto", "masscan", "nmap", "zgrab", "shodan", "censys"}

STATUS_SEVERITY = {
    200: 5, 201: 5, 204: 5, 301: 3, 302: 3, 304: 3,
    400: 15, 401: 30, 403: 25, 404: 10, 405: 15,
    429: 30, 500: 20, 502: 15, 503: 15,
}


class NginxParser(BaseParser):
    name = "nginx"
    source_type = "web"

    def can_parse(self, decoded: dict) -> bool:
        msg = decoded.get("message", decoded.get("_raw", ""))
        return bool(_NGINX_ACCESS.search(str(msg)) or _NGINX_ERROR.search(str(msg)))

    def parse(self, decoded: dict) -> Optional[UnifiedEvent]:
        msg = self._str(decoded, "message", "_raw")
        ev = UnifiedEvent()
        ev.log_source = self.name
        ev.log_source_type = self.source_type
        ev.raw_log = msg
        ev.host_name = self._str(decoded, "host", "hostname")

        m = _NGINX_ACCESS.search(msg)
        if m:
            return self._parse_access(ev, m, decoded)

        m = _NGINX_ERROR.search(msg)
        if m:
            return self._parse_error(ev, m)

        return None

    def _parse_access(self, ev: UnifiedEvent, m: re.Match, decoded: dict) -> UnifiedEvent:
        src_ip, user, ts_str, method, path, status, size, referer, ua = (
            m.group(1), m.group(2), m.group(3), m.group(4),
            m.group(5), m.group(6), m.group(7), m.group(8) or "", m.group(9) or ""
        )

        ev.src_ip = src_ip
        ev.user = None if user == "-" else user
        ev.timestamp_utc = _parse_ts(ts_str)
        ev.http_method = method
        ev.http_url = path[:1024]
        ev.http_status_code = int(status)
        ev.http_user_agent = ua[:256]
        ev.event_type = "http_request"
        ev.action = "http_access"
        ev.outcome = "success" if int(status) < 400 else "failure"

        # Scoring
        base_score = STATUS_SEVERITY.get(int(status), 10)
        path_lower = path.lower()
        ua_lower = ua.lower()

        for pattern in SUSPICIOUS_PATHS:
            if pattern in path_lower:
                base_score = max(base_score, 70)
                ev.tags.append("suspicious_path")
                ev.mitre_technique_ids.append("T1190")
                ev.kill_chain_stage = "initial_access"
                break

        for scanner in SCANNER_UAS:
            if scanner in ua_lower:
                base_score = max(base_score, 60)
                ev.tags.append("scanner_ua")
                ev.mitre_technique_ids.append("T1595")
                ev.kill_chain_stage = "reconnaissance"
                break

        if int(status) == 401 or int(status) == 403:
            ev.mitre_technique_ids.append("T1110")

        ev.set_severity(base_score)
        ev.extra.update({"bytes": size, "referer": referer})
        return ev

    def _parse_error(self, ev: UnifiedEvent, m: re.Match) -> UnifiedEvent:
        ts_str, level, pid, msg_text = m.groups()
        ev.timestamp_utc = _parse_ts(ts_str)
        ev.event_type = "application_error"
        ev.action = "error"
        ev.extra["error_level"] = level
        ev.extra["message"] = msg_text[:512]
        severity_map = {"emerg": 90, "alert": 80, "crit": 70, "error": 40, "warn": 20, "notice": 10, "info": 5}
        ev.set_severity(severity_map.get(level.lower(), 15))
        return ev


def _parse_ts(s: str) -> datetime:
    if not s:
        return datetime.utcnow()
    try:
        return datetime.strptime(s[:20], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        pass
    try:
        return datetime.strptime(s[:19], "%Y/%m/%d %H:%M:%S")
    except ValueError:
        pass
    return datetime.utcnow()
