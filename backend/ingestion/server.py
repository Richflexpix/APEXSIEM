"""
Multi-protocol ingestion server.
Starts UDP syslog, TCP syslog, and HTTP ingest listeners simultaneously.
"""
from __future__ import annotations
import asyncio
import logging
import aiohttp
from aiohttp import web
from config import settings
from ingestion.pipeline import process_raw

log = logging.getLogger("apex.ingestion")

MAX_UDP_SIZE = 65535
MAX_HTTP_BODY = 10 * 1024 * 1024  # 10MB


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    """UDP syslog receiver — RFC 3164 / RFC 5424."""

    def connection_made(self, transport):
        self.transport = transport
        log.info("Syslog UDP listener ready on port %s", settings.syslog_udp_port)

    def datagram_received(self, data: bytes, addr: tuple):
        src_ip = addr[0]
        asyncio.create_task(process_raw(data, collector_ip=src_ip))

    def error_received(self, exc):
        log.warning("UDP error: %s", exc)


class SyslogTCPProtocol(asyncio.Protocol):
    """TCP syslog receiver — handles framing (newline-delimited)."""

    def __init__(self):
        self._buf = b""
        self._peer = None

    def connection_made(self, transport):
        self._peer = transport.get_extra_info("peername")
        self._transport = transport

    def data_received(self, data: bytes):
        self._buf += data
        while b"\n" in self._buf:
            line, self._buf = self._buf.split(b"\n", 1)
            if line.strip():
                src_ip = self._peer[0] if self._peer else None
                asyncio.create_task(process_raw(line, collector_ip=src_ip))

    def connection_lost(self, exc):
        if self._buf.strip():
            src_ip = self._peer[0] if self._peer else None
            asyncio.create_task(process_raw(self._buf, collector_ip=src_ip))


async def handle_http_ingest(request: web.Request) -> web.Response:
    """HTTP ingestion endpoint — accepts JSON, NDJSON, CEF, raw text."""
    try:
        body = await request.read()
        if len(body) > MAX_HTTP_BODY:
            return web.json_response({"error": "payload too large"}, status=413)

        src_ip = request.headers.get("X-Forwarded-For", request.remote)
        if src_ip:
            src_ip = src_ip.split(",")[0].strip()

        ct = request.content_type or ""
        if "json" in ct:
            events = await process_raw(body, collector_ip=src_ip)
        else:
            events = await process_raw(body, collector_ip=src_ip)

        return web.json_response({
            "status": "ok",
            "events_processed": len(events),
        })
    except Exception as e:
        log.error("HTTP ingest error: %s", e)
        return web.json_response({"error": str(e)}, status=500)


async def handle_health(request: web.Request) -> web.Response:
    return web.json_response({"status": "ok", "service": "apex-ingest"})


async def start_http_ingest_server() -> None:
    """Start the dedicated HTTP ingest server on its own port."""
    app = web.Application()
    app.router.add_post("/ingest", handle_http_ingest)
    app.router.add_post("/ingest/json", handle_http_ingest)
    app.router.add_post("/ingest/syslog", handle_http_ingest)
    app.router.add_get("/health", handle_health)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", settings.http_ingest_port)
    await site.start()
    log.info("HTTP ingest server ready on port %s", settings.http_ingest_port)


async def start_all_servers() -> None:
    """Start all ingestion listeners. Call this from the main app startup."""
    loop = asyncio.get_event_loop()

    # UDP Syslog
    try:
        await loop.create_datagram_endpoint(
            SyslogUDPProtocol,
            local_addr=("0.0.0.0", settings.syslog_udp_port),
        )
        log.info("Syslog UDP ready on port %s", settings.syslog_udp_port)
    except Exception as e:
        log.warning("Could not start UDP syslog (port %s): %s — may need root/admin", settings.syslog_udp_port, e)

    # TCP Syslog
    try:
        await loop.create_server(
            SyslogTCPProtocol,
            "0.0.0.0",
            settings.syslog_tcp_port,
        )
        log.info("Syslog TCP ready on port %s", settings.syslog_tcp_port)
    except Exception as e:
        log.warning("Could not start TCP syslog (port %s): %s", settings.syslog_tcp_port, e)

    # HTTP Ingest
    try:
        await start_http_ingest_server()
    except Exception as e:
        log.error("Could not start HTTP ingest server: %s", e)
