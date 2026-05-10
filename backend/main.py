"""
APEX SIEM — FastAPI application entry point.
Starts all background services on startup.
"""
from __future__ import annotations
import asyncio
import logging
import os
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from config import settings
from storage.database import init_db
from ingestion.server import start_all_servers
from detection.rule_manager import RuleManager
from enrichment.threat_intel import ThreatIntelEnricher
from api import auth, events, alerts, cases, rules, assets, dashboard
from api import llm, compliance, threat_intel, tenants

# ── Logging setup ──────────────────────────────────────────────────────────────
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)-8s %(name)-25s %(message)s",
)
log = logging.getLogger("apex.main")

# ── Lifespan (startup / shutdown) ─────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("APEX SIEM starting up...")

    # Initialize database
    await init_db()
    log.info("Database initialized")

    # Load detection rules
    rule_manager = RuleManager.get_instance()
    rule_count = await rule_manager.load_all_rules()
    log.info("Detection engine ready — %d rules loaded", rule_count)

    # Load threat intelligence
    ti = ThreatIntelEnricher()
    await ti.load_from_db()
    log.info("Threat intel loaded: %s", ti.stats())

    # Start ingestion servers (syslog UDP/TCP, HTTP ingest)
    asyncio.create_task(start_all_servers())

    # Schedule periodic threat intel refresh (every 6 hours)
    async def _refresh_ti():
        while True:
            await asyncio.sleep(6 * 3600)
            try:
                await ti.refresh_feeds()
            except Exception as e:
                log.warning("TI refresh failed: %s", e)
    asyncio.create_task(_refresh_ti())

    # Schedule event retention cleanup (every 24 hours)
    async def _cleanup_old_events():
        while True:
            await asyncio.sleep(24 * 3600)
            try:
                from storage.database import get_db
                from datetime import datetime, timedelta
                cutoff = (datetime.utcnow() - timedelta(days=settings.retention_days)).isoformat()
                async with await get_db() as db:
                    await db.execute("DELETE FROM events WHERE timestamp_utc < ?", (cutoff,))
                    await db.commit()
                log.info("Retention cleanup: removed events older than %d days", settings.retention_days)
            except Exception as e:
                log.warning("Retention cleanup failed: %s", e)
    asyncio.create_task(_cleanup_old_events())

    # Initialize ClickHouse if configured
    if settings.storage_backend == "clickhouse":
        try:
            from storage.clickhouse import init_clickhouse
            await init_clickhouse(
                host=settings.clickhouse_host,
                port=settings.clickhouse_port,
                database=settings.clickhouse_database,
                username=settings.clickhouse_username,
                password=settings.clickhouse_password,
            )
            log.info("ClickHouse hot-tier storage initialized")
        except Exception as e:
            log.warning("ClickHouse init failed (falling back to SQLite): %s", e)

    # Auto-import MISP/TAXII feeds on startup if configured
    if settings.misp_url and settings.misp_api_key:
        async def _import_misp():
            try:
                from enrichment.taxii import import_misp_feed
                result = await import_misp_feed(settings.misp_url, settings.misp_api_key)
                log.info("MISP auto-import: %s", result)
            except Exception as e:
                log.warning("MISP import failed: %s", e)
        asyncio.create_task(_import_misp())

    if settings.taxii_url:
        async def _import_taxii():
            try:
                from enrichment.taxii import import_taxii_feed
                result = await import_taxii_feed(
                    url=settings.taxii_url,
                    api_key=settings.taxii_api_key,
                    collection_id=settings.taxii_collection_id,
                )
                log.info("TAXII auto-import: %s", result)
            except Exception as e:
                log.warning("TAXII import failed: %s", e)
        asyncio.create_task(_import_taxii())

    log.info("APEX SIEM is operational")
    yield

    log.info("APEX SIEM shutting down")


# ── FastAPI app ────────────────────────────────────────────────────────────────
app = FastAPI(
    title="APEX SIEM",
    description="World-class open-architecture Security Information and Event Management platform",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Tighten in production with specific origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ────────────────────────────────────────────────────────────────────
app.include_router(auth.router,         prefix="/api/v1/auth",        tags=["Authentication"])
app.include_router(events.router,       prefix="/api/v1/events",      tags=["Events"])
app.include_router(alerts.router,       prefix="/api/v1/alerts",      tags=["Alerts"])
app.include_router(cases.router,        prefix="/api/v1/cases",       tags=["Cases"])
app.include_router(rules.router,        prefix="/api/v1/rules",       tags=["Detection Rules"])
app.include_router(assets.router,       prefix="/api/v1/assets",      tags=["Assets"])
app.include_router(dashboard.router,    prefix="/api/v1/dashboard",   tags=["Dashboard"])
# Phase 2 routers
app.include_router(llm.router,          prefix="/api/v1/llm",         tags=["LLM Assistant"])
app.include_router(compliance.router,   prefix="/api/v1/compliance",  tags=["Compliance"])
app.include_router(threat_intel.router, prefix="/api/v1/threat-intel",tags=["Threat Intelligence"])
app.include_router(tenants.router,      prefix="/api/v1/tenants",     tags=["Multi-tenancy"])


# ── Health / system endpoints ──────────────────────────────────────────────────
@app.get("/health", tags=["System"])
async def health():
    from detection.sigma_engine import SigmaEngine
    from storage.database import get_db
    try:
        async with await get_db() as db:
            await db.execute_fetchall("SELECT 1")
        db_ok = True
    except Exception:
        db_ok = False

    return JSONResponse({
        "status": "ok" if db_ok else "degraded",
        "version": "1.0.0",
        "database": "ok" if db_ok else "error",
        "rules_loaded": SigmaEngine.get_instance().rule_count,
    })


@app.get("/api/v1/system/info", tags=["System"])
async def system_info():
    from detection.sigma_engine import SigmaEngine
    from storage.database import count_events
    from enrichment.threat_intel import ThreatIntelEnricher

    ti = ThreatIntelEnricher()
    return {
        "version": "1.0.0",
        "rules_loaded": SigmaEngine.get_instance().rule_count,
        "events_24h": await count_events(hours=24),
        "threat_intel": ti.stats(),
        "data_dir": settings.data_dir,
        "retention_days": settings.retention_days,
        "geoip_enabled": settings.geoip_enabled,
        "ollama_enabled": bool(settings.ollama_url),
    }


# ── HTTP Ingest shortcut (mirrors the dedicated ingest server) ─────────────────
@app.post("/ingest", tags=["Ingest"], include_in_schema=True)
async def ingest_events_shortcut(request_body: dict | list):
    """Direct API ingest — no auth required for agent compatibility."""
    import json
    from ingestion.pipeline import process_raw
    data = request_body if isinstance(request_body, list) else [request_body]
    count = 0
    for item in data:
        evts = await process_raw(json.dumps(item).encode())
        count += len(evts)
    return {"status": "ok", "events_processed": count}
