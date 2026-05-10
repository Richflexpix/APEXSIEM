"""
ClickHouse hot-tier adapter — drop-in replacement for SQLite event storage.
Enables 100k+ EPS with columnar compression and sub-second OLAP queries.

To activate: set STORAGE_BACKEND=clickhouse in .env.
The SQLite layer remains active for alerts, cases, rules, users, etc.
Only the events table is moved to ClickHouse for scale.

Schema: ReplacingMergeTree for idempotent inserts,
        partitioned by toYYYYMM(timestamp_utc) for fast time-range pruning.
"""
from __future__ import annotations
import asyncio
import json
import logging
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any

log = logging.getLogger("apex.storage.clickhouse")

try:
    import clickhouse_connect  # type: ignore
    _CH_AVAILABLE = True
except ImportError:
    _CH_AVAILABLE = False


# ── Schema ────────────────────────────────────────────────────────────────────

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS apex_events (
    event_id            String,
    timestamp_utc       DateTime64(3, 'UTC'),
    ingested_at         DateTime64(3, 'UTC'),
    tenant_id           LowCardinality(String) DEFAULT 'default',
    log_source          LowCardinality(String),
    log_source_type     LowCardinality(String),
    host_name           String,
    host_ip             IPv4,
    src_ip              IPv4,
    dest_ip             IPv4,
    user                String,
    user_domain         String,
    event_type          LowCardinality(String),
    action              String,
    outcome             LowCardinality(String),
    severity            UInt8 DEFAULT 0,
    severity_label      LowCardinality(String) DEFAULT 'info',
    windows_event_id    UInt32 DEFAULT 0,
    http_url            String,
    http_status_code    UInt16 DEFAULT 0,
    mitre_technique_ids Array(String),
    kill_chain_stage    LowCardinality(String),
    ioc_matches         String,   -- JSON array
    threat_score        UInt8 DEFAULT 0,
    tags                Array(String),
    raw_log             String,
    extra               String    -- JSON object
) ENGINE = ReplacingMergeTree()
PARTITION BY toYYYYMM(timestamp_utc)
ORDER BY (tenant_id, timestamp_utc, event_id)
TTL timestamp_utc + toIntervalDay(90)
SETTINGS index_granularity = 8192;
"""

INSERT_COLUMNS = [
    "event_id", "timestamp_utc", "ingested_at", "tenant_id",
    "log_source", "log_source_type", "host_name", "host_ip",
    "src_ip", "dest_ip", "user", "user_domain",
    "event_type", "action", "outcome", "severity", "severity_label",
    "windows_event_id", "http_url", "http_status_code",
    "mitre_technique_ids", "kill_chain_stage", "ioc_matches",
    "threat_score", "tags", "raw_log", "extra",
]


class ClickHouseStorage:
    """
    Async wrapper around clickhouse-connect for APEX event storage.
    Uses connection pooling for concurrent ingestion.
    """

    def __init__(
        self,
        host: str = "localhost",
        port: int = 8123,
        database: str = "apex",
        username: str = "default",
        password: str = "",
    ):
        if not _CH_AVAILABLE:
            raise ImportError(
                "clickhouse-connect not installed. "
                "Add it to requirements.txt: clickhouse-connect>=0.7"
            )
        self.host = host
        self.port = port
        self.database = database
        self.username = username
        self.password = password
        self._client = None

    async def connect(self) -> None:
        loop = asyncio.get_event_loop()
        self._client = await loop.run_in_executor(
            None,
            lambda: clickhouse_connect.get_client(
                host=self.host,
                port=self.port,
                database=self.database,
                username=self.username,
                password=self.password,
                connect_timeout=10,
            )
        )
        log.info("ClickHouse connected to %s:%d/%s", self.host, self.port, self.database)

    async def init_schema(self) -> None:
        await self._execute(f"CREATE DATABASE IF NOT EXISTS {self.database}")
        await self._execute(CREATE_TABLE_SQL)
        log.info("ClickHouse schema ready")

    async def _execute(self, sql: str, parameters=None) -> None:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None,
            lambda: self._client.command(sql, parameters=parameters)
        )

    async def insert_event(self, event_dict: dict) -> None:
        row = _dict_to_row(event_dict)
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None,
            lambda: self._client.insert("apex_events", [row], column_names=INSERT_COLUMNS)
        )

    async def insert_events_batch(self, events: list[dict]) -> None:
        if not events:
            return
        rows = [_dict_to_row(e) for e in events]
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None,
            lambda: self._client.insert("apex_events", rows, column_names=INSERT_COLUMNS)
        )

    async def query_events(
        self,
        limit: int = 100,
        offset: int = 0,
        hours: int = 24,
        severity_min: int = 0,
        src_ip: Optional[str] = None,
        host_name: Optional[str] = None,
        user: Optional[str] = None,
        event_type: Optional[str] = None,
        search: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> List[Dict]:
        since = datetime.utcnow() - timedelta(hours=hours)
        conditions = [
            f"timestamp_utc > '{since.isoformat()}'",
            f"severity >= {severity_min}",
        ]
        if tenant_id:
            conditions.append(f"tenant_id = '{tenant_id}'")
        if src_ip:
            conditions.append(f"src_ip = toIPv4('{src_ip}')")
        if host_name:
            conditions.append(f"host_name ILIKE '%{host_name}%'")
        if user:
            conditions.append(f"user ILIKE '%{user}%'")
        if event_type:
            conditions.append(f"event_type = '{event_type}'")
        if search:
            conditions.append(
                f"(raw_log ILIKE '%{search}%' OR host_name ILIKE '%{search}%' "
                f"OR user ILIKE '%{search}%' OR toString(src_ip) ILIKE '%{search}%')"
            )

        where = " AND ".join(conditions)
        sql = (
            f"SELECT * FROM apex_events WHERE {where} "
            f"ORDER BY timestamp_utc DESC LIMIT {limit} OFFSET {offset}"
        )

        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(
            None,
            lambda: self._client.query(sql)
        )
        return [dict(zip(result.column_names, row)) for row in result.result_rows]

    async def count_events(self, hours: int = 24, severity_min: int = 0) -> int:
        since = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
        sql = (
            f"SELECT COUNT() FROM apex_events "
            f"WHERE timestamp_utc > '{since}' AND severity >= {severity_min}"
        )
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(None, lambda: self._client.query(sql))
        return result.result_rows[0][0] if result.result_rows else 0

    async def get_eps_stats(self, minutes: int = 60) -> dict:
        """Events-per-second statistics for the last N minutes."""
        sql = f"""
            SELECT
                toUnixTimestamp(toStartOfMinute(timestamp_utc)) as minute_ts,
                count() as event_count
            FROM apex_events
            WHERE timestamp_utc > now() - INTERVAL {minutes} MINUTE
            GROUP BY minute_ts
            ORDER BY minute_ts
        """
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(None, lambda: self._client.query(sql))
        rows = result.result_rows
        if not rows:
            return {"current_eps": 0, "peak_eps": 0, "avg_eps": 0}
        counts = [r[1] / 60.0 for r in rows]
        return {
            "current_eps": round(counts[-1] if counts else 0, 1),
            "peak_eps": round(max(counts), 1),
            "avg_eps": round(sum(counts) / len(counts), 1),
        }


def _dict_to_row(d: dict) -> list:
    def _safe_ip(ip: Optional[str]) -> str:
        if not ip or not ip.replace(".", "").isdigit():
            return "0.0.0.0"
        return ip

    def _ts(v: Any) -> str:
        if isinstance(v, datetime):
            return v.isoformat()
        return str(v) if v else "1970-01-01 00:00:00"

    return [
        d.get("event_id", ""),
        _ts(d.get("timestamp_utc")),
        _ts(d.get("ingested_at")),
        d.get("tenant_id", "default"),
        d.get("log_source", ""),
        d.get("log_source_type", ""),
        d.get("host_name", ""),
        _safe_ip(d.get("host_ip")),
        _safe_ip(d.get("src_ip")),
        _safe_ip(d.get("dest_ip")),
        d.get("user", ""),
        d.get("user_domain", ""),
        d.get("event_type", ""),
        d.get("action", ""),
        d.get("outcome", ""),
        int(d.get("severity", 0)),
        d.get("severity_label", "info"),
        int(d.get("windows_event_id") or 0),
        d.get("http_url", ""),
        int(d.get("http_status_code") or 0),
        d.get("mitre_technique_ids", []) if isinstance(d.get("mitre_technique_ids"), list)
            else json.loads(d.get("mitre_technique_ids") or "[]"),
        d.get("kill_chain_stage", ""),
        json.dumps(d.get("ioc_matches", [])) if not isinstance(d.get("ioc_matches"), str)
            else d.get("ioc_matches", "[]"),
        int(d.get("threat_score", 0)),
        d.get("tags", []) if isinstance(d.get("tags"), list)
            else json.loads(d.get("tags") or "[]"),
        (d.get("raw_log", "") or "")[:4096],
        json.dumps(d.get("extra", {})) if not isinstance(d.get("extra"), str)
            else d.get("extra", "{}"),
    ]


# ── Factory ───────────────────────────────────────────────────────────────────

_instance: Optional[ClickHouseStorage] = None


def get_clickhouse() -> Optional[ClickHouseStorage]:
    return _instance


async def init_clickhouse(host: str, port: int, database: str, username: str, password: str) -> ClickHouseStorage:
    global _instance
    _instance = ClickHouseStorage(host, port, database, username, password)
    await _instance.connect()
    await _instance.init_schema()
    return _instance
