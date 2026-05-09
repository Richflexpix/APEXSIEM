"""
Unified Event Schema (UES) — OCSF + ECS compatible.
Every event parsed by APEX SIEM is normalized to this structure.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, List
from datetime import datetime
import uuid


@dataclass
class GeoInfo:
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    asn: Optional[int] = None
    asn_org: Optional[str] = None


@dataclass
class ProcessInfo:
    name: Optional[str] = None
    pid: Optional[int] = None
    ppid: Optional[int] = None
    command_line: Optional[str] = None
    executable: Optional[str] = None
    hash_sha256: Optional[str] = None
    parent_name: Optional[str] = None


@dataclass
class NetworkInfo:
    protocol: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    bytes_sent: Optional[int] = None
    bytes_received: Optional[int] = None
    direction: Optional[str] = None  # inbound/outbound/lateral


@dataclass
class UnifiedEvent:
    # Identity
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp_utc: datetime = field(default_factory=datetime.utcnow)
    ingested_at: datetime = field(default_factory=datetime.utcnow)

    # Source metadata
    log_source: str = ""          # parser name: "windows_event", "nginx", etc.
    log_source_type: str = ""     # category: "endpoint", "network", "cloud"
    collector_ip: Optional[str] = None

    # Host
    host_name: Optional[str] = None
    host_ip: Optional[str] = None
    host_fqdn: Optional[str] = None
    host_os: Optional[str] = None
    host_os_version: Optional[str] = None
    host_asset_id: Optional[str] = None  # linked to asset inventory

    # Network
    src_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    src_geo: Optional[GeoInfo] = None
    dest_geo: Optional[GeoInfo] = None
    network: Optional[NetworkInfo] = None

    # Identity
    user: Optional[str] = None
    user_domain: Optional[str] = None
    user_sid: Optional[str] = None
    user_id: Optional[str] = None  # linked to identity store

    # Process
    process: Optional[ProcessInfo] = None

    # Event classification
    event_type: str = "generic"   # authentication, process_creation, network, file, etc.
    event_category: str = "generic"
    action: Optional[str] = None  # allowed/denied/executed/created/deleted/modified/failed
    outcome: str = "unknown"      # success/failure/unknown

    # Severity
    severity: int = 0             # 0-100
    severity_label: str = "info"  # info/low/medium/high/critical

    # Windows-specific
    windows_event_id: Optional[int] = None
    windows_channel: Optional[str] = None

    # HTTP-specific
    http_method: Optional[str] = None
    http_url: Optional[str] = None
    http_status_code: Optional[int] = None
    http_user_agent: Optional[str] = None

    # File operations
    file_path: Optional[str] = None
    file_name: Optional[str] = None
    file_hash_sha256: Optional[str] = None

    # MITRE ATT&CK
    mitre_technique_ids: List[str] = field(default_factory=list)
    mitre_tactic_ids: List[str] = field(default_factory=list)
    kill_chain_stage: Optional[str] = None

    # Threat intel
    ioc_matches: List[dict] = field(default_factory=list)
    threat_score: int = 0         # 0-100 enriched risk score

    # Labels and raw data
    tags: List[str] = field(default_factory=list)
    raw_log: str = ""
    extra: dict = field(default_factory=dict)  # parser-specific overflow fields

    def to_dict(self) -> dict:
        def _serialize(obj):
            if isinstance(obj, datetime):
                return obj.isoformat()
            if isinstance(obj, (GeoInfo, ProcessInfo, NetworkInfo)):
                return {k: v for k, v in obj.__dict__.items() if v is not None}
            if isinstance(obj, list):
                return [_serialize(i) for i in obj]
            if isinstance(obj, dict):
                return {k: _serialize(v) for k, v in obj.items()}
            return obj

        return {k: _serialize(v) for k, v in self.__dict__.items() if v is not None and v != [] and v != {}}

    def set_severity(self, score: int) -> None:
        self.severity = max(0, min(100, score))
        if score >= 90:
            self.severity_label = "critical"
        elif score >= 70:
            self.severity_label = "high"
        elif score >= 40:
            self.severity_label = "medium"
        elif score >= 10:
            self.severity_label = "low"
        else:
            self.severity_label = "info"
