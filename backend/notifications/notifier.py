"""
Notification dispatcher — routes alerts to Email, Slack, Teams, PagerDuty, Webhook.
All dispatches are async and fire-and-forget; failures are logged but never crash the pipeline.
"""
from __future__ import annotations
import json
import logging
from datetime import datetime
from typing import Optional

import aiohttp

from config import settings

log = logging.getLogger("apex.notifier")

SEVERITY_COLORS = {
    "critical": "#ef4444",
    "high":     "#f97316",
    "medium":   "#eab308",
    "low":      "#22c55e",
    "info":     "#6366f1",
}

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
    "info":     "🔵",
}


async def dispatch_alert(alert: dict) -> None:
    """Fan-out alert notification to all configured channels."""
    sev = alert.get("severity_label", "medium")
    sev_score = alert.get("severity", 50)

    # Only notify on medium+ severity by default
    if sev_score < 40:
        return

    tasks = []
    if settings.slack_webhook_url:
        tasks.append(_send_slack(alert))
    if settings.teams_webhook_url:
        tasks.append(_send_teams(alert))
    if settings.smtp_host and settings.alert_email_to and sev_score >= 70:
        tasks.append(_send_email(alert))
    if settings.pagerduty_routing_key and sev in ("critical", "high"):
        tasks.append(_send_pagerduty(alert))

    for coro in tasks:
        try:
            await coro
        except Exception as e:
            log.warning("Notification dispatch failed: %s", e)


async def _send_slack(alert: dict) -> None:
    sev = alert.get("severity_label", "medium")
    color = SEVERITY_COLORS.get(sev, "#6366f1")
    emoji = SEVERITY_EMOJI.get(sev, "🔵")
    risk = alert.get("risk_score", alert.get("severity", 0))
    entity = alert.get("entity", "unknown")
    mitre = ", ".join(json.loads(alert.get("mitre_technique_ids", "[]")) or [])

    payload = {
        "attachments": [{
            "color": color,
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"{emoji} {alert.get('rule_name', 'Alert')}"}
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Severity:* {sev.upper()}"},
                        {"type": "mrkdwn", "text": f"*Risk Score:* {risk}/100"},
                        {"type": "mrkdwn", "text": f"*Entity:* {entity}"},
                        {"type": "mrkdwn", "text": f"*Host:* {alert.get('host_name', 'N/A')}"},
                        {"type": "mrkdwn", "text": f"*User:* {alert.get('user', 'N/A')}"},
                        {"type": "mrkdwn", "text": f"*MITRE:* {mitre or 'N/A'}"},
                    ]
                },
            ] + ([{
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"_{alert.get('description', '')[:200]}_"}
            }] if alert.get("description") else []) + [
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Open in APEX"},
                            "url": f"http://localhost:3000/alerts/{alert.get('alert_id', '')}",
                            "style": "danger" if sev in ("critical", "high") else "primary",
                        }
                    ]
                }
            ],
            "footer": "APEX SIEM",
            "ts": str(int(datetime.utcnow().timestamp())),
        }]
    }

    async with aiohttp.ClientSession() as session:
        resp = await session.post(
            settings.slack_webhook_url, json=payload,
            timeout=aiohttp.ClientTimeout(total=10)
        )
        if resp.status != 200:
            log.warning("Slack notification failed: HTTP %s", resp.status)


async def _send_teams(alert: dict) -> None:
    sev = alert.get("severity_label", "medium")
    color = SEVERITY_COLORS.get(sev, "#6366f1").lstrip("#")
    risk = alert.get("risk_score", alert.get("severity", 0))

    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": color,
        "summary": alert.get("rule_name"),
        "sections": [{
            "activityTitle": f"**{alert.get('rule_name')}**",
            "activitySubtitle": f"Severity: {sev.upper()} | Risk: {risk}/100",
            "facts": [
                {"name": "Entity", "value": alert.get("entity", "N/A")},
                {"name": "Host", "value": alert.get("host_name", "N/A")},
                {"name": "User", "value": alert.get("user", "N/A")},
                {"name": "Kill Chain", "value": alert.get("kill_chain_stage", "N/A")},
                {"name": "First Seen", "value": alert.get("first_seen", "N/A")},
            ],
            "text": alert.get("description", "")[:300],
        }],
        "potentialAction": [{
            "@type": "OpenUri",
            "name": "Open in APEX SIEM",
            "targets": [{"os": "default", "uri": f"http://localhost:3000/alerts/{alert.get('alert_id', '')}"}]
        }],
    }

    async with aiohttp.ClientSession() as session:
        await session.post(settings.teams_webhook_url, json=payload,
                           timeout=aiohttp.ClientTimeout(total=10))


async def _send_email(alert: dict) -> None:
    import smtplib
    import ssl
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText

    sev = alert.get("severity_label", "medium")
    color = SEVERITY_COLORS.get(sev, "#6366f1")
    risk = alert.get("risk_score", alert.get("severity", 0))

    html = f"""
    <html><body style="font-family:sans-serif;background:#0a0e1a;color:#e2e8f0;padding:20px">
    <div style="max-width:600px;margin:auto;background:#111827;border-radius:8px;padding:24px;border-left:4px solid {color}">
      <h2 style="color:{color};margin-top:0">{alert.get('rule_name', 'APEX Alert')}</h2>
      <table style="width:100%;border-collapse:collapse">
        <tr><td style="padding:6px;color:#9ca3af">Severity</td><td style="padding:6px;color:{color};font-weight:bold">{sev.upper()}</td></tr>
        <tr><td style="padding:6px;color:#9ca3af">Risk Score</td><td style="padding:6px">{risk}/100</td></tr>
        <tr><td style="padding:6px;color:#9ca3af">Entity</td><td style="padding:6px">{alert.get('entity','N/A')}</td></tr>
        <tr><td style="padding:6px;color:#9ca3af">Host</td><td style="padding:6px">{alert.get('host_name','N/A')}</td></tr>
        <tr><td style="padding:6px;color:#9ca3af">User</td><td style="padding:6px">{alert.get('user','N/A')}</td></tr>
        <tr><td style="padding:6px;color:#9ca3af">Kill Chain</td><td style="padding:6px">{alert.get('kill_chain_stage','N/A')}</td></tr>
        <tr><td style="padding:6px;color:#9ca3af">First Seen</td><td style="padding:6px">{alert.get('first_seen','N/A')}</td></tr>
      </table>
      <p style="color:#9ca3af;margin-top:16px">{alert.get('description','')[:500]}</p>
      <a href="http://localhost:3000/alerts/{alert.get('alert_id','')}"
         style="display:inline-block;margin-top:16px;padding:10px 20px;background:{color};color:#fff;text-decoration:none;border-radius:4px">
        Open in APEX SIEM
      </a>
    </div></body></html>
    """

    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[APEX {sev.upper()}] {alert.get('rule_name', 'Alert')}"
    msg["From"] = settings.smtp_from
    msg["To"] = settings.alert_email_to
    msg.attach(MIMEText(html, "html"))

    import asyncio
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _send_smtp, msg)


def _send_smtp(msg) -> None:
    import smtplib, ssl
    ctx = ssl.create_default_context()
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as server:
        server.ehlo()
        if settings.smtp_port == 587:
            server.starttls(context=ctx)
        if settings.smtp_user:
            server.login(settings.smtp_user, settings.smtp_pass or "")
        server.sendmail(settings.smtp_from, settings.alert_email_to, msg.as_string())


async def _send_pagerduty(alert: dict) -> None:
    sev = alert.get("severity_label", "high")
    pd_sev = {"critical": "critical", "high": "error", "medium": "warning", "low": "info"}.get(sev, "warning")

    payload = {
        "routing_key": settings.pagerduty_routing_key,
        "event_action": "trigger",
        "dedup_key": f"apex:{alert.get('rule_id','')}:{alert.get('entity','')}",
        "payload": {
            "summary": f"[APEX] {alert.get('rule_name','')} — {alert.get('entity','')}",
            "severity": pd_sev,
            "source": "APEX SIEM",
            "custom_details": {
                "risk_score": alert.get("risk_score"),
                "host": alert.get("host_name"),
                "user": alert.get("user"),
                "kill_chain": alert.get("kill_chain_stage"),
            },
        },
        "links": [{
            "href": f"http://localhost:3000/alerts/{alert.get('alert_id','')}",
            "text": "Open in APEX SIEM",
        }],
    }

    async with aiohttp.ClientSession() as session:
        await session.post(
            "https://events.pagerduty.com/v2/enqueue",
            json=payload, timeout=aiohttp.ClientTimeout(total=10)
        )
