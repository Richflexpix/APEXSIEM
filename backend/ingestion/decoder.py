"""
Format decoder — detects and extracts raw events from any wire format.
Supports: JSON, NDJSON, syslog RFC3164/5424, CEF, LEEF, XML, plain text.
"""
from __future__ import annotations
import json
import re
import xml.etree.ElementTree as ET
from typing import List, Dict, Any, Tuple


# RFC 3164 syslog: <PRI>Month Day HH:MM:SS host tag: message
_RFC3164 = re.compile(
    r'^<(\d{1,3})>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?):\s*(.*)',
    re.DOTALL
)

# RFC 5424 syslog: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
_RFC5424 = re.compile(
    r'^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)',
    re.DOTALL
)

# CEF: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
_CEF_PREFIX = re.compile(r'^CEF:(\d+)\|(.+)', re.DOTALL)

# LEEF: LEEF:Version|Vendor|Product|Version|Event ID|key=value...
_LEEF_PREFIX = re.compile(r'^LEEF:(\d[\.\d]*)\|(.+)', re.DOTALL)


def detect_and_parse(raw: str | bytes) -> List[Dict[str, Any]]:
    """Return list of decoded records (one raw message can carry multiple NDJSON records)."""
    if isinstance(raw, bytes):
        raw = _safe_decode(raw)

    raw = raw.strip()
    if not raw:
        return []

    # NDJSON — multiple JSON objects on separate lines
    if "\n" in raw and raw.lstrip().startswith("{"):
        results = []
        for line in raw.splitlines():
            line = line.strip()
            if line:
                parsed = _try_json(line)
                results.append(parsed if parsed else {"_raw": line, "_format": "unknown"})
        return results

    # Single JSON
    parsed = _try_json(raw)
    if parsed:
        parsed["_format"] = "json"
        return [parsed]

    # CEF
    m = _CEF_PREFIX.match(raw)
    if m:
        return [_parse_cef(raw, m)]

    # LEEF
    m = _LEEF_PREFIX.match(raw)
    if m:
        return [_parse_leef(raw, m)]

    # Syslog RFC 5424
    m = _RFC5424.match(raw)
    if m:
        return [_parse_rfc5424(raw, m)]

    # Syslog RFC 3164
    m = _RFC3164.match(raw)
    if m:
        return [_parse_rfc3164(raw, m)]

    # Windows Event XML
    if "<Event " in raw or "<Events>" in raw:
        return [_parse_windows_xml(raw)]

    # Plain text fallback
    return [{"_raw": raw, "_format": "plain", "message": raw}]


def _safe_decode(b: bytes) -> str:
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return b.decode(enc)
        except Exception:
            continue
    return b.decode("utf-8", errors="replace")


def _try_json(s: str) -> Dict | None:
    if not s.startswith("{"):
        return None
    try:
        return json.loads(s)
    except Exception:
        return None


def _parse_rfc3164(raw: str, m: re.Match) -> Dict:
    pri, dt, host, tag, msg = m.groups()
    facility = int(pri) >> 3
    severity = int(pri) & 0x7
    return {
        "_format": "syslog_rfc3164",
        "_raw": raw,
        "syslog_priority": int(pri),
        "syslog_facility": facility,
        "syslog_severity": severity,
        "timestamp_str": dt,
        "host": host,
        "process": tag.split("[")[0] if "[" in tag else tag,
        "pid": tag.split("[")[1].rstrip("]") if "[" in tag else None,
        "message": msg,
    }


def _parse_rfc5424(raw: str, m: re.Match) -> Dict:
    pri, ver, ts, host, app, procid, msgid, rest = m.groups()
    facility = int(pri) >> 3
    severity = int(pri) & 0x7
    return {
        "_format": "syslog_rfc5424",
        "_raw": raw,
        "syslog_priority": int(pri),
        "syslog_facility": facility,
        "syslog_severity": severity,
        "timestamp_str": ts,
        "host": host,
        "process": app,
        "pid": procid if procid != "-" else None,
        "message": rest,
    }


def _parse_cef(raw: str, m: re.Match) -> Dict:
    parts = raw.split("|", 8)
    result = {
        "_format": "cef",
        "_raw": raw,
        "cef_version": parts[0].replace("CEF:", "").strip(),
        "device_vendor": parts[1] if len(parts) > 1 else "",
        "device_product": parts[2] if len(parts) > 2 else "",
        "device_version": parts[3] if len(parts) > 3 else "",
        "signature_id": parts[4] if len(parts) > 4 else "",
        "name": parts[5] if len(parts) > 5 else "",
        "severity": parts[6] if len(parts) > 6 else "0",
    }
    if len(parts) > 7:
        result.update(_parse_kv_extension(parts[7]))
    return result


def _parse_leef(raw: str, m: re.Match) -> Dict:
    parts = raw.split("|", 5)
    result = {
        "_format": "leef",
        "_raw": raw,
        "leef_version": parts[0].replace("LEEF:", "").strip(),
        "vendor": parts[1] if len(parts) > 1 else "",
        "product": parts[2] if len(parts) > 2 else "",
        "version": parts[3] if len(parts) > 3 else "",
        "event_id": parts[4] if len(parts) > 4 else "",
    }
    if len(parts) > 5:
        result.update(_parse_kv_extension(parts[5]))
    return result


def _parse_windows_xml(raw: str) -> Dict:
    try:
        root = ET.fromstring(raw)
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        result = {"_format": "windows_xml", "_raw": raw}

        system = root.find("e:System", ns)
        if system is not None:
            eid = system.find("e:EventID", ns)
            if eid is not None:
                result["EventID"] = int(eid.text or 0)
            ts = system.find("e:TimeCreated", ns)
            if ts is not None:
                result["TimeCreated"] = ts.get("SystemTime", "")
            computer = system.find("e:Computer", ns)
            if computer is not None:
                result["Computer"] = computer.text
            channel = system.find("e:Channel", ns)
            if channel is not None:
                result["Channel"] = channel.text

        event_data = root.find("e:EventData", ns)
        if event_data is not None:
            for data in event_data.findall("e:Data", ns):
                name = data.get("Name", "")
                if name:
                    result[name] = data.text or ""
        return result
    except Exception:
        return {"_format": "windows_xml_error", "_raw": raw, "message": raw}


def _parse_kv_extension(ext: str) -> Dict:
    result = {}
    # Handle escaped spaces: key=value pairs, values may be quoted
    for match in re.finditer(r'(\w+)=((?:[^=\s\\]|\\.|"[^"]*")+)', ext):
        key, val = match.group(1), match.group(2).strip('"')
        result[key] = val
    return result
