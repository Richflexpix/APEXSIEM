"""
Storage layer — SQLite via aiosqlite.
Designed so ClickHouse can replace it for production scale.
"""
from __future__ import annotations
import aiosqlite
import json
import os
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from config import settings

DB_PATH = os.path.join(settings.data_dir, "apex.db")


async def get_db() -> aiosqlite.Connection:
    os.makedirs(settings.data_dir, exist_ok=True)
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA journal_mode=WAL")
    await db.execute("PRAGMA synchronous=NORMAL")
    await db.execute("PRAGMA cache_size=-64000")  # 64MB cache
    return db


async def init_db() -> None:
    async with await get_db() as db:
        await db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                log_source TEXT,
                log_source_type TEXT,
                host_name TEXT,
                host_ip TEXT,
                src_ip TEXT,
                dest_ip TEXT,
                user TEXT,
                user_domain TEXT,
                event_type TEXT,
                action TEXT,
                outcome TEXT,
                severity INTEGER DEFAULT 0,
                severity_label TEXT DEFAULT 'info',
                windows_event_id INTEGER,
                http_url TEXT,
                http_status_code INTEGER,
                mitre_technique_ids TEXT DEFAULT '[]',
                kill_chain_stage TEXT,
                ioc_matches TEXT DEFAULT '[]',
                threat_score INTEGER DEFAULT 0,
                tags TEXT DEFAULT '[]',
                raw_log TEXT,
                extra TEXT DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
            CREATE INDEX IF NOT EXISTS idx_events_host ON events(host_name);
            CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
            CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
            CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity INTEGER NOT NULL,
                severity_label TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                status TEXT DEFAULT 'open',
                event_ids TEXT DEFAULT '[]',
                entity TEXT,
                entity_type TEXT,
                src_ip TEXT,
                dest_ip TEXT,
                host_name TEXT,
                user TEXT,
                mitre_technique_ids TEXT DEFAULT '[]',
                kill_chain_stage TEXT,
                risk_score INTEGER DEFAULT 0,
                count INTEGER DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                assigned_to TEXT,
                case_id TEXT,
                disposition TEXT,
                disposition_note TEXT,
                suppressed INTEGER DEFAULT 0,
                tags TEXT DEFAULT '[]',
                extra TEXT DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);
            CREATE INDEX IF NOT EXISTS idx_alerts_entity ON alerts(entity);
            CREATE INDEX IF NOT EXISTS idx_alerts_first_seen ON alerts(first_seen);

            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT DEFAULT 'medium',
                status TEXT DEFAULT 'open',
                assigned_to TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                closed_at TEXT,
                sla_hours INTEGER DEFAULT 24,
                alert_ids TEXT DEFAULT '[]',
                event_ids TEXT DEFAULT '[]',
                mitre_technique_ids TEXT DEFAULT '[]',
                tags TEXT DEFAULT '[]',
                notes TEXT DEFAULT '[]',
                checklist TEXT DEFAULT '[]',
                disposition TEXT,
                extra TEXT DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS rules (
                rule_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                severity TEXT DEFAULT 'medium',
                status TEXT DEFAULT 'production',
                source TEXT DEFAULT 'sigma',
                rule_yaml TEXT,
                compiled_condition TEXT,
                mitre_technique_ids TEXT DEFAULT '[]',
                tags TEXT DEFAULT '[]',
                false_positive_rate REAL DEFAULT 0.0,
                trigger_count INTEGER DEFAULT 0,
                last_triggered TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS assets (
                asset_id TEXT PRIMARY KEY,
                hostname TEXT,
                ip_addresses TEXT DEFAULT '[]',
                mac_address TEXT,
                os_name TEXT,
                os_version TEXT,
                owner TEXT,
                business_unit TEXT,
                criticality INTEGER DEFAULT 3,
                tags TEXT DEFAULT '[]',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                open_vulns INTEGER DEFAULT 0,
                edr_status TEXT DEFAULT 'unknown',
                extra TEXT DEFAULT '{}'
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_hostname ON assets(hostname);

            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT,
                hashed_password TEXT NOT NULL,
                role TEXT DEFAULT 'analyst',
                is_active INTEGER DEFAULT 1,
                created_at TEXT NOT NULL,
                last_login TEXT,
                mfa_enabled INTEGER DEFAULT 0,
                mfa_secret TEXT
            );

            CREATE TABLE IF NOT EXISTS ioc_feed (
                ioc_id TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                value TEXT NOT NULL,
                source TEXT,
                confidence INTEGER DEFAULT 50,
                severity TEXT DEFAULT 'medium',
                description TEXT,
                tags TEXT DEFAULT '[]',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                expires_at TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_ioc_value_type ON ioc_feed(value, type);
            CREATE INDEX IF NOT EXISTS idx_ioc_type ON ioc_feed(type);

            CREATE TABLE IF NOT EXISTS audit_log (
                log_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                user_id TEXT,
                username TEXT,
                action TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                details TEXT,
                ip_address TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);

            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                max_events_per_day INTEGER DEFAULT 1000000,
                retention_days INTEGER DEFAULT 90,
                allowed_integrations TEXT DEFAULT '[]',
                contact_email TEXT,
                is_active INTEGER DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                extra TEXT DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS ueba_profiles (
                entity TEXT PRIMARY KEY,
                entity_type TEXT DEFAULT 'user',
                risk_score INTEGER DEFAULT 0,
                last_seen TEXT,
                sample_count INTEGER DEFAULT 0,
                last_location TEXT,
                profile_data TEXT DEFAULT '{}',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS beaconing_pairs (
                pair_id TEXT PRIMARY KEY,
                src_ip TEXT NOT NULL,
                dest_ip TEXT NOT NULL,
                connection_count INTEGER DEFAULT 0,
                dominant_period_sec REAL,
                cv REAL,
                is_beacon INTEGER DEFAULT 0,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_beaconing_pair ON beaconing_pairs(src_ip, dest_ip);
        """)
        await db.commit()
        await _run_migrations(db)
        await _ensure_admin_user(db)


async def _run_migrations(db: aiosqlite.Connection) -> None:
    """Idempotent schema migrations for additive column/index changes."""
    migrations = [
        "ALTER TABLE events ADD COLUMN tenant_id TEXT DEFAULT 'default'",
        "ALTER TABLE alerts ADD COLUMN tenant_id TEXT DEFAULT 'default'",
        "ALTER TABLE cases ADD COLUMN tenant_id TEXT DEFAULT 'default'",
        "ALTER TABLE users ADD COLUMN tenant_id TEXT DEFAULT 'default'",
        "CREATE INDEX IF NOT EXISTS idx_events_tenant ON events(tenant_id)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_tenant ON alerts(tenant_id)",
    ]
    for sql in migrations:
        try:
            await db.execute(sql)
        except Exception:
            pass  # Column already exists — safe to ignore
    await db.commit()


async def _ensure_admin_user(db: aiosqlite.Connection) -> None:
    from passlib.context import CryptContext
    import uuid
    pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

    row = await db.execute_fetchall("SELECT user_id FROM users WHERE username = 'admin'")
    if not row:
        await db.execute(
            """INSERT INTO users (user_id, username, email, hashed_password, role, created_at)
               VALUES (?, 'admin', 'admin@apex-siem.local', ?, 'admin', ?)""",
            (str(uuid.uuid4()), pwd_ctx.hash(settings.admin_password), datetime.utcnow().isoformat())
        )
        await db.commit()


async def insert_event(event_dict: dict) -> None:
    async with await get_db() as db:
        await db.execute("""
            INSERT OR REPLACE INTO events
            (event_id, timestamp_utc, ingested_at, log_source, log_source_type,
             host_name, host_ip, src_ip, dest_ip, user, user_domain,
             event_type, action, outcome, severity, severity_label,
             windows_event_id, http_url, http_status_code,
             mitre_technique_ids, kill_chain_stage, ioc_matches,
             threat_score, tags, raw_log, extra)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            event_dict.get("event_id"),
            event_dict.get("timestamp_utc"),
            event_dict.get("ingested_at"),
            event_dict.get("log_source"),
            event_dict.get("log_source_type"),
            event_dict.get("host_name"),
            event_dict.get("host_ip"),
            event_dict.get("src_ip"),
            event_dict.get("dest_ip"),
            event_dict.get("user"),
            event_dict.get("user_domain"),
            event_dict.get("event_type"),
            event_dict.get("action"),
            event_dict.get("outcome"),
            event_dict.get("severity", 0),
            event_dict.get("severity_label", "info"),
            event_dict.get("windows_event_id"),
            event_dict.get("http_url"),
            event_dict.get("http_status_code"),
            json.dumps(event_dict.get("mitre_technique_ids", [])),
            event_dict.get("kill_chain_stage"),
            json.dumps(event_dict.get("ioc_matches", [])),
            event_dict.get("threat_score", 0),
            json.dumps(event_dict.get("tags", [])),
            event_dict.get("raw_log", "")[:4096],
            json.dumps(event_dict.get("extra", {})),
        ))
        await db.commit()


async def query_events(
    limit: int = 100,
    offset: int = 0,
    hours: int = 24,
    severity_min: int = 0,
    src_ip: Optional[str] = None,
    host_name: Optional[str] = None,
    user: Optional[str] = None,
    event_type: Optional[str] = None,
    search: Optional[str] = None,
) -> List[Dict]:
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
    params: list = [since, severity_min]
    where = ["timestamp_utc > ?", "severity >= ?"]

    if src_ip:
        where.append("src_ip = ?"); params.append(src_ip)
    if host_name:
        where.append("host_name LIKE ?"); params.append(f"%{host_name}%")
    if user:
        where.append("user LIKE ?"); params.append(f"%{user}%")
    if event_type:
        where.append("event_type = ?"); params.append(event_type)
    if search:
        where.append("(raw_log LIKE ? OR host_name LIKE ? OR user LIKE ? OR src_ip LIKE ?)")
        params.extend([f"%{search}%"] * 4)

    sql = f"""
        SELECT * FROM events WHERE {' AND '.join(where)}
        ORDER BY timestamp_utc DESC LIMIT ? OFFSET ?
    """
    params.extend([limit, offset])

    async with await get_db() as db:
        rows = await db.execute_fetchall(sql, params)
        return [_row_to_event(dict(r)) for r in rows]


async def count_events(hours: int = 24, severity_min: int = 0) -> int:
    since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
    async with await get_db() as db:
        row = await db.execute_fetchall(
            "SELECT COUNT(*) as c FROM events WHERE timestamp_utc > ? AND severity >= ?",
            (since, severity_min)
        )
        return row[0]["c"] if row else 0


def _row_to_event(row: dict) -> dict:
    for field in ("mitre_technique_ids", "ioc_matches", "tags"):
        if isinstance(row.get(field), str):
            try:
                row[field] = json.loads(row[field])
            except Exception:
                row[field] = []
    if isinstance(row.get("extra"), str):
        try:
            row["extra"] = json.loads(row["extra"])
        except Exception:
            row["extra"] = {}
    return row
