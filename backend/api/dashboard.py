"""Dashboard API — aggregated metrics for SOC Overview and Executive views."""
from __future__ import annotations
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query

from api.auth import get_current_user
from storage.database import get_db

router = APIRouter()


@router.get("/overview")
async def soc_overview(
    hours: int = Query(24, ge=1, le=168),
    current_user=Depends(get_current_user)
):
    """Single call returning everything the SOC Overview dashboard needs."""
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
    prev_since = (datetime.utcnow() - timedelta(hours=hours * 2)).isoformat()

    async with await get_db() as db:
        # Event totals
        total_events = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM events WHERE timestamp_utc > ?", (since,)
        ))[0]["c"]

        prev_events = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM events WHERE timestamp_utc > ? AND timestamp_utc <= ?",
            (prev_since, since)
        ))[0]["c"]

        # Alert totals
        open_alerts = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM alerts WHERE status = 'open' AND suppressed = 0"
        ))[0]["c"]

        critical_alerts = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM alerts WHERE severity_label IN ('critical','high') AND status = 'open' AND suppressed = 0"
        ))[0]["c"]

        # Case totals
        open_cases = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM cases WHERE status = 'open'"
        ))[0]["c"]

        sla_breached = (await db.execute_fetchall("""
            SELECT COUNT(*) as c FROM cases WHERE status = 'open'
              AND datetime(created_at, '+' || sla_hours || ' hours') < datetime('now')
        """))[0]["c"]

        # IOC matches in window
        ioc_hits = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM events WHERE timestamp_utc > ? AND ioc_matches != '[]'",
            (since,)
        ))[0]["c"]

        # Events per hour (sparkline)
        eps_rows = await db.execute_fetchall("""
            SELECT strftime('%Y-%m-%dT%H:00:00', timestamp_utc) as hour,
                   COUNT(*) as count
            FROM events WHERE timestamp_utc > ?
            GROUP BY hour ORDER BY hour
        """, (since,))

        # Alerts by severity
        alert_sev = await db.execute_fetchall("""
            SELECT severity_label, COUNT(*) as count FROM alerts
            WHERE status = 'open' AND suppressed = 0
            GROUP BY severity_label
        """)

        # Top 10 alert rules (24h)
        top_rules = await db.execute_fetchall("""
            SELECT rule_name, COUNT(*) as count, MAX(risk_score) as max_risk
            FROM alerts WHERE first_seen > ? AND suppressed = 0
            GROUP BY rule_name ORDER BY count DESC LIMIT 10
        """, (since,))

        # Top source hosts
        top_hosts = await db.execute_fetchall("""
            SELECT host_name, COUNT(*) as count FROM events
            WHERE timestamp_utc > ? AND host_name IS NOT NULL
            GROUP BY host_name ORDER BY count DESC LIMIT 10
        """, (since,))

        # Top source IPs
        top_ips = await db.execute_fetchall("""
            SELECT src_ip, COUNT(*) as count FROM events
            WHERE timestamp_utc > ? AND src_ip IS NOT NULL
            GROUP BY src_ip ORDER BY count DESC LIMIT 10
        """, (since,))

        # Kill chain distribution
        kill_chain = await db.execute_fetchall("""
            SELECT kill_chain_stage, COUNT(*) as count FROM alerts
            WHERE first_seen > ? AND kill_chain_stage IS NOT NULL AND suppressed = 0
            GROUP BY kill_chain_stage ORDER BY count DESC
        """, (since,))

        # Log source health (sources seen in last 10 min)
        healthy_sources = await db.execute_fetchall("""
            SELECT log_source, MAX(timestamp_utc) as last_seen, COUNT(*) as count
            FROM events WHERE timestamp_utc > datetime('now', '-60 minutes')
            GROUP BY log_source
        """)

        # MITRE technique coverage
        mitre_hits = await db.execute_fetchall("""
            SELECT mitre_technique_ids FROM alerts
            WHERE first_seen > ? AND mitre_technique_ids != '[]' AND suppressed = 0
            LIMIT 500
        """, (since,))

    # Compute EPS
    current_eps = total_events / max(hours * 3600, 1)
    event_trend = (
        round((total_events - prev_events) / max(prev_events, 1) * 100, 1)
        if prev_events > 0 else 0
    )

    # Extract MITRE technique IDs
    import json as _json
    mitre_seen: dict[str, int] = {}
    for row in mitre_hits:
        try:
            ids = _json.loads(row["mitre_technique_ids"])
            for tid in ids:
                tid_upper = tid.upper()
                mitre_seen[tid_upper] = mitre_seen.get(tid_upper, 0) + 1
        except Exception:
            pass

    return {
        "period_hours": hours,
        "events": {
            "total": total_events,
            "prev_total": prev_events,
            "trend_pct": event_trend,
            "eps": round(current_eps, 2),
            "timeline": [dict(r) for r in eps_rows],
        },
        "alerts": {
            "open": open_alerts,
            "critical_and_high": critical_alerts,
            "ioc_matches": ioc_hits,
            "by_severity": {r["severity_label"]: r["count"] for r in alert_sev},
            "top_rules": [dict(r) for r in top_rules],
        },
        "cases": {
            "open": open_cases,
            "sla_breached": sla_breached,
        },
        "top_hosts": [dict(r) for r in top_hosts],
        "top_ips": [dict(r) for r in top_ips],
        "kill_chain": [dict(r) for r in kill_chain],
        "log_source_health": [
            {**dict(r), "status": "healthy" if r["last_seen"] > (datetime.utcnow() - timedelta(minutes=10)).isoformat() else "stale"}
            for r in healthy_sources
        ],
        "mitre_techniques_seen": mitre_seen,
        "generated_at": datetime.utcnow().isoformat(),
    }


@router.get("/executive")
async def executive_summary(current_user=Depends(get_current_user)):
    """Single-page CISO view — no raw data, insights only."""
    this_month = (datetime.utcnow().replace(day=1)).isoformat()
    last_month = (datetime.utcnow().replace(day=1) - timedelta(days=1)).replace(day=1).isoformat()

    async with await get_db() as db:
        incidents_this_month = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM cases WHERE created_at > ?", (this_month,)
        ))[0]["c"]

        incidents_last_month = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM cases WHERE created_at > ? AND created_at < ?",
            (last_month, this_month)
        ))[0]["c"]

        closed_cases = await db.execute_fetchall("""
            SELECT AVG((julianday(closed_at) - julianday(created_at)) * 24) as avg_hours
            FROM cases WHERE closed_at IS NOT NULL AND created_at > ?
        """, (this_month,))

        top_threats = await db.execute_fetchall("""
            SELECT severity_label, COUNT(*) as count FROM alerts
            WHERE first_seen > ? AND suppressed = 0
            GROUP BY severity_label ORDER BY count DESC
        """, (this_month,))

        total_assets = (await db.execute_fetchall("SELECT COUNT(*) as c FROM assets"))[0]["c"]
        total_rules = (await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM rules WHERE status = 'production'"
        ))[0]["c"]

    avg_mttr = closed_cases[0]["avg_hours"] if closed_cases else None

    return {
        "incidents": {
            "this_month": incidents_this_month,
            "last_month": incidents_last_month,
            "trend": "up" if incidents_this_month > incidents_last_month else "down",
        },
        "mttr_hours": round(avg_mttr, 1) if avg_mttr else None,
        "threat_summary": {r["severity_label"]: r["count"] for r in top_threats},
        "assets_monitored": total_assets,
        "detection_rules_active": total_rules,
        "generated_at": datetime.utcnow().isoformat(),
    }


@router.get("/threat-intel")
async def threat_intel_stats(current_user=Depends(get_current_user)):
    from enrichment.threat_intel import ThreatIntelEnricher
    ti = ThreatIntelEnricher()

    async with await get_db() as db:
        total_iocs = (await db.execute_fetchall("SELECT COUNT(*) as c FROM ioc_feed"))[0]["c"]
        by_type = await db.execute_fetchall(
            "SELECT type, COUNT(*) as count FROM ioc_feed GROUP BY type ORDER BY count DESC"
        )
        recent_hits = await db.execute_fetchall("""
            SELECT src_ip, host_name, timestamp_utc FROM events
            WHERE ioc_matches != '[]' ORDER BY timestamp_utc DESC LIMIT 20
        """)

    return {
        "total_iocs": total_iocs,
        "by_type": {r["type"]: r["count"] for r in by_type},
        "recent_ioc_hits": [dict(r) for r in recent_hits],
        "feed_stats": ti.stats(),
    }
