"""
UEBA — User and Entity Behavior Analytics.
Isolation Forest baseline + impossible travel detection.
Risk score 0-100 per entity.
"""
from __future__ import annotations
import asyncio
import json
import logging
import math
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

log = logging.getLogger("apex.ueba")

# ── In-memory entity profiles ────────────────────────────────────────────────
# entity -> list of recent feature vectors (rolling 30-day window)
_profiles: dict[str, list[dict]] = defaultdict(list)
_risk_scores: dict[str, int] = {}
_last_locations: dict[str, dict] = {}  # entity -> {lat, lon, ts, city}

# Approx km/h upper bound for legitimate travel
_MAX_TRAVEL_KMH = 900  # commercial flight speed


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    R = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _hour_of_day(ts: str) -> int:
    try:
        return datetime.fromisoformat(ts).hour
    except Exception:
        return datetime.utcnow().hour


def _day_of_week(ts: str) -> int:
    try:
        return datetime.fromisoformat(ts).weekday()
    except Exception:
        return datetime.utcnow().weekday()


def _isolation_score(samples: list[dict], new_sample: dict) -> float:
    """
    Simplified isolation forest approximation using average path length.
    Returns 0.0 (normal) to 1.0 (anomalous).
    Requires at least 20 samples to be meaningful.
    """
    if len(samples) < 20:
        return 0.0

    keys = ["hour_of_day", "day_of_week", "bytes_out_mb", "event_count_per_hour"]
    recent = samples[-200:]  # cap at 200 for performance

    def path_length(sample: dict, subset: list[dict], depth: int = 0, limit: int = 12) -> float:
        if depth >= limit or len(subset) <= 1:
            return depth + _c(len(subset))
        key = keys[depth % len(keys)]
        vals = [s.get(key, 0) for s in subset]
        mn, mx = min(vals), max(vals)
        if mx == mn:
            return path_length(sample, subset, depth + 1, limit)
        split = mn + (mx - mn) * 0.5
        sv = sample.get(key, 0)
        left = [s for s in subset if s.get(key, 0) <= split]
        right = [s for s in subset if s.get(key, 0) > split]
        if sv <= split:
            return path_length(sample, left, depth + 1, limit)
        return path_length(sample, right, depth + 1, limit)

    n = len(recent)
    avg_path = sum(path_length(new_sample, recent) for _ in range(10)) / 10
    score = 2 ** (-avg_path / _c(n))
    return max(0.0, min(1.0, (score - 0.5) * 2))


def _c(n: int) -> float:
    if n <= 1:
        return 1.0
    return 2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n


async def analyze_event(event: dict) -> Optional[dict]:
    """
    Analyze a single event for behavioral anomalies.
    Returns an alert dict if anomaly detected, else None.
    """
    entity = event.get("user") or event.get("src_ip") or event.get("host_name")
    if not entity:
        return None

    ts = event.get("timestamp_utc") or datetime.utcnow().isoformat()
    hour = _hour_of_day(ts)
    dow = _day_of_week(ts)

    extra = event.get("extra") or {}
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except Exception:
            extra = {}

    # Build feature vector
    sample = {
        "hour_of_day": hour,
        "day_of_week": dow,
        "bytes_out_mb": float(extra.get("bytes_out", 0)) / 1_048_576,
        "event_count_per_hour": 1.0,
        "src_ip": event.get("src_ip", ""),
    }

    profile = _profiles[entity]

    # Check impossible travel
    impossible_travel = None
    geo = extra.get("geoip") or {}
    lat = geo.get("latitude")
    lon = geo.get("longitude")
    city = geo.get("city", "Unknown")

    if lat and lon and entity in _last_locations:
        prev = _last_locations[entity]
        try:
            prev_lat = float(prev["lat"])
            prev_lon = float(prev["lon"])
            prev_ts = datetime.fromisoformat(prev["ts"])
            curr_ts = datetime.fromisoformat(ts)
            elapsed_h = max(0.01, (curr_ts - prev_ts).total_seconds() / 3600)
            dist_km = _haversine_km(prev_lat, prev_lon, float(lat), float(lon))
            speed_kmh = dist_km / elapsed_h
            if speed_kmh > _MAX_TRAVEL_KMH and dist_km > 200:
                impossible_travel = {
                    "from_city": prev.get("city", "Unknown"),
                    "to_city": city,
                    "dist_km": round(dist_km),
                    "elapsed_h": round(elapsed_h, 2),
                    "speed_kmh": round(speed_kmh),
                }
        except Exception:
            pass

    if lat and lon:
        _last_locations[entity] = {"lat": lat, "lon": lon, "ts": ts, "city": city}

    # Isolation Forest score
    iso_score = _isolation_score(profile, sample)

    # Append sample to profile (keep 500 per entity)
    profile.append(sample)
    if len(profile) > 500:
        profile.pop(0)

    # Compute risk score (0-100)
    risk = 0
    anomaly_reasons = []

    if iso_score > 0.6:
        contrib = int(iso_score * 60)
        risk += contrib
        anomaly_reasons.append(f"behavioral_anomaly (score={iso_score:.2f})")

    # After-hours login (outside 07:00-20:00)
    if event.get("event_type") == "authentication" and event.get("outcome") == "success":
        if hour < 7 or hour > 20:
            risk += 20
            anomaly_reasons.append(f"after_hours_login (hour={hour})")

    if impossible_travel:
        risk += 40
        anomaly_reasons.append(
            f"impossible_travel ({impossible_travel['from_city']} -> {impossible_travel['to_city']}, "
            f"{impossible_travel['dist_km']}km in {impossible_travel['elapsed_h']}h)"
        )

    risk = min(100, risk)
    _risk_scores[entity] = max(_risk_scores.get(entity, 0), risk)

    if risk >= 50:
        return await _create_ueba_alert(entity, event, risk, anomaly_reasons, impossible_travel)

    return None


async def _create_ueba_alert(
    entity: str,
    event: dict,
    risk: int,
    reasons: list[str],
    impossible_travel: Optional[dict],
) -> dict:
    from storage.database import get_db
    from notifications.notifier import dispatch_alert

    severity_label = "critical" if risk >= 80 else "high" if risk >= 65 else "medium"
    severity_num = {"medium": 45, "high": 72, "critical": 90}[severity_label]

    title = "UEBA: Impossible Travel Detected" if impossible_travel else "UEBA: Behavioral Anomaly Detected"
    desc = f"Entity '{entity}' risk score {risk}/100. Reasons: {'; '.join(reasons)}"

    now = datetime.utcnow().isoformat()
    alert_id = str(uuid.uuid4())
    alert = {
        "alert_id": alert_id,
        "rule_id": "ueba:behavioral_anomaly",
        "rule_name": title,
        "severity": severity_num,
        "severity_label": severity_label,
        "title": title,
        "description": desc,
        "status": "open",
        "event_ids": json.dumps([event.get("event_id", "")]),
        "entity": entity,
        "entity_type": "user" if event.get("user") else "ip",
        "src_ip": event.get("src_ip"),
        "dest_ip": event.get("dest_ip"),
        "host_name": event.get("host_name"),
        "user": event.get("user"),
        "mitre_technique_ids": json.dumps(["T1078", "T1550"]),
        "kill_chain_stage": "credential_access",
        "risk_score": risk,
        "count": 1,
        "first_seen": now,
        "last_seen": now,
        "suppressed": 0,
        "tags": json.dumps(["ueba", "behavioral"]),
        "extra": json.dumps({
            "risk_score": risk,
            "reasons": reasons,
            "impossible_travel": impossible_travel,
        }),
    }

    try:
        async with await get_db() as db:
            await db.execute("""
                INSERT OR IGNORE INTO alerts
                (alert_id, rule_id, rule_name, severity, severity_label, title,
                 description, status, event_ids, entity, entity_type, src_ip,
                 dest_ip, host_name, user, mitre_technique_ids, kill_chain_stage,
                 risk_score, count, first_seen, last_seen, suppressed, tags, extra)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, tuple(alert.values()))
            await db.commit()
        asyncio.create_task(dispatch_alert(alert))
        log.warning("UEBA alert: %s | entity=%s | risk=%d", title, entity, risk)
    except Exception as e:
        log.error("UEBA alert persistence failed: %s", e)

    return alert


def get_entity_risk(entity: str) -> int:
    return _risk_scores.get(entity, 0)


def get_all_risks() -> dict[str, int]:
    return dict(_risk_scores)
