"""
C2 Beaconing Detection — FFT-based periodic connection pattern detector.
Identifies hosts communicating with external IPs at suspiciously regular intervals,
which is a hallmark of C2 (command-and-control) malware.
"""
from __future__ import annotations
import asyncio
import cmath
import json
import logging
import math
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

log = logging.getLogger("apex.beaconing")

# ── State: (src_ip, dest_ip) -> list of connection timestamps (unix epoch)
_conn_times: dict[tuple[str, str], list[float]] = defaultdict(list)

# Minimum connections before FFT analysis
_MIN_CONNECTIONS = 8

# Maximum connections to keep per pair (sliding window)
_MAX_CONNECTIONS = 200

# Minimum beacon period (5 seconds) and maximum (6 hours)
_MIN_PERIOD_SEC = 5
_MAX_PERIOD_SEC = 6 * 3600

# FFT amplitude ratio threshold: dominant frequency must be this much stronger
# than the average to be considered a beacon
_AMPLITUDE_THRESHOLD = 3.0

# Internal IP ranges — skip beaconing analysis for internal-to-internal traffic
_PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2",
                     "192.168.", "127.", "::1", "fc00:", "fd")


def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


def _fft(x: list[complex]) -> list[complex]:
    """Cooley-Tukey FFT — pure Python, no numpy dependency."""
    n = len(x)
    if n <= 1:
        return x
    if n % 2 != 0:
        # Zero-pad to next power of 2
        target = 1 << math.ceil(math.log2(n + 1))
        x = x + [complex(0)] * (target - n)
        n = target
    even = _fft(x[0::2])
    odd = _fft(x[1::2])
    T = [cmath.exp(-2j * cmath.pi * k / n) * odd[k] for k in range(n // 2)]
    return [even[k] + T[k] for k in range(n // 2)] + \
           [even[k] - T[k] for k in range(n // 2)]


def _dominant_period(timestamps: list[float]) -> Optional[dict]:
    """
    Run FFT on inter-arrival time series.
    Returns dominant period info if beaconing pattern detected.
    """
    if len(timestamps) < _MIN_CONNECTIONS:
        return None

    ts_sorted = sorted(timestamps)
    intervals = [ts_sorted[i+1] - ts_sorted[i] for i in range(len(ts_sorted) - 1)]

    if not intervals:
        return None

    # Filter unreasonably large gaps (> 6h breaks the periodicity assumption)
    intervals = [iv for iv in intervals if iv < _MAX_PERIOD_SEC]
    if len(intervals) < _MIN_CONNECTIONS - 1:
        return None

    mean_interval = sum(intervals) / len(intervals)
    if mean_interval < _MIN_PERIOD_SEC:
        return None

    # Compute coefficient of variation (low CV = very regular = beaconing)
    variance = sum((iv - mean_interval) ** 2 for iv in intervals) / len(intervals)
    std_dev = math.sqrt(variance)
    cv = std_dev / mean_interval if mean_interval > 0 else 1.0

    # FFT on interval signal
    n_fft = 1 << math.ceil(math.log2(len(intervals)))
    signal = [complex(iv) for iv in intervals] + [complex(0)] * (n_fft - len(intervals))
    spectrum = _fft(signal)

    # Magnitudes (skip DC at index 0)
    magnitudes = [abs(c) for c in spectrum[1:n_fft // 2 + 1]]
    if not magnitudes:
        return None

    avg_mag = sum(magnitudes) / len(magnitudes)
    if avg_mag == 0:
        return None

    max_mag = max(magnitudes)
    dominant_idx = magnitudes.index(max_mag) + 1  # +1 for the skipped DC
    amplitude_ratio = max_mag / avg_mag

    # Compute period from dominant frequency
    sampling_rate = 1.0  # 1 sample per interval
    dominant_freq = dominant_idx / n_fft * sampling_rate
    period_sec = 1.0 / dominant_freq if dominant_freq > 0 else float("inf")

    is_beacon = (
        amplitude_ratio >= _AMPLITUDE_THRESHOLD
        and _MIN_PERIOD_SEC <= period_sec <= _MAX_PERIOD_SEC
        and cv < 0.4  # low coefficient of variation = regular timing
    )

    return {
        "mean_interval_sec": round(mean_interval, 1),
        "std_dev_sec": round(std_dev, 1),
        "cv": round(cv, 3),
        "dominant_period_sec": round(period_sec, 1),
        "amplitude_ratio": round(amplitude_ratio, 2),
        "sample_count": len(timestamps),
        "is_beacon": is_beacon,
    }


async def record_connection(event: dict) -> Optional[dict]:
    """
    Record a network connection event and check for beaconing pattern.
    Returns alert dict if beaconing detected, else None.
    """
    src = event.get("src_ip", "")
    dest = event.get("dest_ip", "")

    if not src or not dest:
        return None

    # Skip internal-to-internal traffic
    if _is_private(dest):
        return None

    # Skip loopback
    if src.startswith("127.") or dest.startswith("127."):
        return None

    pair = (src, dest)
    ts_str = event.get("timestamp_utc") or datetime.utcnow().isoformat()
    try:
        ts = datetime.fromisoformat(ts_str).timestamp()
    except Exception:
        ts = datetime.utcnow().timestamp()

    conn_list = _conn_times[pair]
    conn_list.append(ts)

    # Sliding window — keep only last 200 connections
    if len(conn_list) > _MAX_CONNECTIONS:
        conn_list.pop(0)

    # Only analyze once we have enough samples
    if len(conn_list) < _MIN_CONNECTIONS:
        return None

    # Run analysis every 5 connections to avoid constant FFT
    if len(conn_list) % 5 != 0:
        return None

    result = _dominant_period(conn_list)
    if result and result["is_beacon"]:
        return await _create_beacon_alert(src, dest, result, event)

    return None


async def _create_beacon_alert(src: str, dest: str, analysis: dict, event: dict) -> Optional[dict]:
    from storage.database import get_db
    from notifications.notifier import dispatch_alert

    period = analysis["dominant_period_sec"]
    if period >= 3600:
        period_str = f"{period/3600:.1f}h"
    elif period >= 60:
        period_str = f"{period/60:.1f}m"
    else:
        period_str = f"{period:.0f}s"

    title = f"C2 Beaconing Detected: {src} -> {dest} every ~{period_str}"
    desc = (
        f"Host {src} is making periodic connections to {dest} every ~{period_str} "
        f"(CV={analysis['cv']}, amplitude_ratio={analysis['amplitude_ratio']}x). "
        f"This pattern is consistent with C2 malware beaconing."
    )

    now = datetime.utcnow().isoformat()
    alert_id = str(uuid.uuid4())

    alert = {
        "alert_id": alert_id,
        "rule_id": "beaconing:c2_periodic",
        "rule_name": "C2 Beaconing Detected",
        "severity": 72,
        "severity_label": "high",
        "title": title,
        "description": desc,
        "status": "open",
        "event_ids": json.dumps([event.get("event_id", "")]),
        "entity": src,
        "entity_type": "ip",
        "src_ip": src,
        "dest_ip": dest,
        "host_name": event.get("host_name"),
        "user": event.get("user"),
        "mitre_technique_ids": json.dumps(["T1071", "T1571", "T1008"]),
        "kill_chain_stage": "command_and_control",
        "risk_score": 75,
        "count": analysis["sample_count"],
        "first_seen": now,
        "last_seen": now,
        "suppressed": 0,
        "tags": json.dumps(["c2", "beaconing", "network"]),
        "extra": json.dumps({"beaconing_analysis": analysis}),
    }

    try:
        async with await get_db() as db:
            # Check for existing open beacon alert for same pair (dedup)
            existing = await db.execute_fetchall(
                "SELECT alert_id FROM alerts WHERE rule_id=? AND src_ip=? AND dest_ip=? AND status='open'",
                ("beaconing:c2_periodic", src, dest)
            )
            if existing:
                # Update last_seen and count instead
                await db.execute(
                    "UPDATE alerts SET last_seen=?, count=count+1 WHERE alert_id=?",
                    (now, existing[0]["alert_id"])
                )
                await db.commit()
                return None

            await db.execute("""
                INSERT INTO alerts
                (alert_id, rule_id, rule_name, severity, severity_label, title,
                 description, status, event_ids, entity, entity_type, src_ip,
                 dest_ip, host_name, user, mitre_technique_ids, kill_chain_stage,
                 risk_score, count, first_seen, last_seen, suppressed, tags, extra)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, tuple(alert.values()))
            await db.commit()

        asyncio.create_task(dispatch_alert(alert))
        log.warning("Beaconing alert: %s -> %s period=%s", src, dest, period_str)
        return alert
    except Exception as e:
        log.error("Beaconing alert persistence failed: %s", e)
        return None


def get_top_beacons(n: int = 20) -> list[dict]:
    """Return top N most active connection pairs (by connection count)."""
    pairs = sorted(_conn_times.items(), key=lambda x: len(x[1]), reverse=True)[:n]
    results = []
    for (src, dest), times in pairs:
        analysis = _dominant_period(times) or {}
        results.append({
            "src_ip": src,
            "dest_ip": dest,
            "connection_count": len(times),
            "is_beacon": analysis.get("is_beacon", False),
            "period_sec": analysis.get("dominant_period_sec"),
            "cv": analysis.get("cv"),
        })
    return results
