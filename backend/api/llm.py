"""
LLM Triage Assistant — Ollama local LLM integration.
Provides:
  - Alert explanation and triage recommendations
  - AQL (Apex Query Language) generation from natural language
  - Event summarization
All inference stays on-premise (no data leaves the machine).
"""
from __future__ import annotations
import json
import logging
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from api.auth import get_current_user
from config import settings

log = logging.getLogger("apex.llm")
router = APIRouter()


# ── Request / Response models ─────────────────────────────────────────────────

class TriageRequest(BaseModel):
    alert_id: str
    context_events: Optional[list[dict]] = None
    question: Optional[str] = None


class QueryGenRequest(BaseModel):
    natural_language: str
    examples: Optional[list[dict]] = None


class SummarizeRequest(BaseModel):
    events: list[dict]
    max_tokens: int = 512


class LLMResponse(BaseModel):
    answer: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    available: bool = True


# ── Ollama client ─────────────────────────────────────────────────────────────

async def _ollama_generate(prompt: str, system: str = "", max_tokens: int = 1024) -> str:
    if not settings.ollama_url:
        raise HTTPException(503, "Ollama not configured — set OLLAMA_URL in .env")

    url = settings.ollama_url.rstrip("/") + "/api/generate"
    payload = {
        "model": settings.ollama_model,
        "prompt": prompt,
        "system": system,
        "stream": False,
        "options": {
            "num_predict": max_tokens,
            "temperature": 0.3,
            "top_p": 0.9,
        },
    }

    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("response", "").strip()
    except httpx.TimeoutException:
        raise HTTPException(504, "Ollama timed out — model may be loading, try again in 30s")
    except httpx.ConnectError:
        raise HTTPException(503, f"Cannot connect to Ollama at {settings.ollama_url}")
    except Exception as e:
        log.error("Ollama error: %s", e)
        raise HTTPException(502, f"Ollama error: {e}")


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/status", summary="Check LLM availability")
async def llm_status(user=Depends(get_current_user)):
    if not settings.ollama_url:
        return {"available": False, "reason": "OLLAMA_URL not configured"}
    try:
        url = settings.ollama_url.rstrip("/") + "/api/tags"
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(url)
            models = resp.json().get("models", [])
            names = [m["name"] for m in models]
        return {
            "available": True,
            "ollama_url": settings.ollama_url,
            "configured_model": settings.ollama_model,
            "available_models": names,
        }
    except Exception as e:
        return {"available": False, "reason": str(e)}


@router.post("/triage", response_model=LLMResponse, summary="AI-powered alert triage")
async def triage_alert(req: TriageRequest, user=Depends(get_current_user)):
    from storage.database import get_db

    # Load alert
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            "SELECT * FROM alerts WHERE alert_id = ?", (req.alert_id,)
        )
    if not rows:
        raise HTTPException(404, "Alert not found")

    alert = dict(rows[0])
    for f in ("event_ids", "mitre_technique_ids", "tags", "extra"):
        if isinstance(alert.get(f), str):
            try:
                alert[f] = json.loads(alert[f])
            except Exception:
                pass

    # Build context
    alert_summary = (
        f"Alert: {alert['title']}\n"
        f"Severity: {alert['severity_label'].upper()} (score {alert['severity']})\n"
        f"Description: {alert['description']}\n"
        f"Entity: {alert.get('entity', 'N/A')} ({alert.get('entity_type', '')})\n"
        f"Source IP: {alert.get('src_ip', 'N/A')}\n"
        f"Host: {alert.get('host_name', 'N/A')}\n"
        f"User: {alert.get('user', 'N/A')}\n"
        f"MITRE ATT&CK: {', '.join(alert.get('mitre_technique_ids', []))}\n"
        f"Kill Chain: {alert.get('kill_chain_stage', 'N/A')}\n"
        f"Risk Score: {alert.get('risk_score', 0)}/100\n"
        f"Status: {alert.get('status', 'open')}\n"
    )

    events_text = ""
    if req.context_events:
        events_text = "\nRelated Events (last 5):\n"
        for ev in req.context_events[:5]:
            events_text += (
                f"  - [{ev.get('timestamp_utc', '')}] {ev.get('event_type', '')} | "
                f"user={ev.get('user', '')} src={ev.get('src_ip', '')} "
                f"outcome={ev.get('outcome', '')}\n"
            )

    question = req.question or "Analyze this alert. What happened? Is it likely a true positive or false positive? What should the analyst do next?"

    system = (
        "You are APEX, an expert cybersecurity analyst AI assistant embedded in a SIEM platform. "
        "You analyze security alerts with deep knowledge of MITRE ATT&CK, threat hunting, "
        "incident response, and adversary techniques. Be concise, structured, and actionable. "
        "Format your response with sections: ## Assessment, ## Indicators, ## Recommended Actions, ## False Positive Likelihood."
    )

    prompt = f"{alert_summary}{events_text}\n\nAnalyst Question: {question}\n\nYour analysis:"

    answer = await _ollama_generate(prompt, system=system, max_tokens=1024)
    return LLMResponse(answer=answer, model=settings.ollama_model, available=True)


@router.post("/query-gen", response_model=LLMResponse, summary="Natural language to AQL query")
async def generate_query(req: QueryGenRequest, user=Depends(get_current_user)):
    schema_desc = (
        "The APEX SIEM event table has these fields: "
        "timestamp_utc, host_name, host_ip, src_ip, dest_ip, user, user_domain, "
        "event_type (authentication/process_creation/network/dns/file/registry/scheduled_task), "
        "action, outcome (success/failure), severity (0-100), severity_label (info/low/medium/high/critical), "
        "windows_event_id, http_url, http_status_code, mitre_technique_ids, kill_chain_stage, "
        "ioc_matches, threat_score, tags, raw_log. "
        "The API accepts: hours, severity_min, src_ip, host_name, user, event_type, search parameters."
    )

    examples_text = ""
    if req.examples:
        examples_text = "\nExamples:\n"
        for ex in req.examples[:3]:
            examples_text += f"  Q: {ex.get('q')} -> API: {ex.get('api')}\n"

    system = (
        "You are a SIEM query expert. Convert natural language questions into APEX SIEM API query parameters. "
        "Return a JSON object with only the applicable fields from: hours, severity_min, src_ip, host_name, "
        "user, event_type, search. Also provide a brief explanation."
    )

    prompt = (
        f"{schema_desc}{examples_text}\n\n"
        f"Natural language query: \"{req.natural_language}\"\n\n"
        "Return a JSON object with query parameters and an 'explanation' field:"
    )

    answer = await _ollama_generate(prompt, system=system, max_tokens=512)
    return LLMResponse(answer=answer, model=settings.ollama_model, available=True)


@router.post("/summarize", response_model=LLMResponse, summary="Summarize a set of events")
async def summarize_events(req: SummarizeRequest, user=Depends(get_current_user)):
    if not req.events:
        raise HTTPException(400, "No events provided")

    events_text = ""
    for ev in req.events[:20]:
        events_text += (
            f"[{ev.get('timestamp_utc', '')}] {ev.get('event_type', 'unknown')} | "
            f"host={ev.get('host_name', '')} user={ev.get('user', '')} "
            f"src={ev.get('src_ip', '')} dest={ev.get('dest_ip', '')} "
            f"outcome={ev.get('outcome', '')} severity={ev.get('severity_label', '')}\n"
        )

    system = (
        "You are a cybersecurity analyst. Summarize the following security events concisely. "
        "Identify patterns, potential threats, affected entities, and any indicators of compromise. "
        "Be brief and structured."
    )
    prompt = f"Summarize these security events:\n\n{events_text}\n\nSummary:"

    answer = await _ollama_generate(prompt, system=system, max_tokens=req.max_tokens)
    return LLMResponse(answer=answer, model=settings.ollama_model, available=True)


@router.post("/explain-rule", response_model=LLMResponse, summary="Explain a detection rule in plain English")
async def explain_rule(rule_id: str, user=Depends(get_current_user)):
    from storage.database import get_db

    async with await get_db() as db:
        rows = await db.execute_fetchall(
            "SELECT * FROM rules WHERE rule_id = ?", (rule_id,)
        )
    if not rows:
        raise HTTPException(404, "Rule not found")

    rule = dict(rows[0])
    system = (
        "You are a cybersecurity expert. Explain detection rules in plain English for SOC analysts. "
        "Cover: what the rule detects, why it matters, typical false positive scenarios, and tuning tips."
    )
    prompt = (
        f"Explain this detection rule:\n\n"
        f"Name: {rule['name']}\n"
        f"Severity: {rule['severity']}\n"
        f"MITRE: {rule.get('mitre_technique_ids', '')}\n"
        f"Rule YAML:\n{rule.get('rule_yaml', 'N/A')}\n\n"
        "Plain English explanation:"
    )

    answer = await _ollama_generate(prompt, system=system, max_tokens=768)
    return LLMResponse(answer=answer, model=settings.ollama_model, available=True)
