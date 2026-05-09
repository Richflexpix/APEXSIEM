"""
Windows Event Log parser.
Maps critical Security/System/PowerShell Event IDs to UES fields.
Covers: 4624/4625/4648/4768/4769/4771/4776/4672/4698/4720/4732/
        4756/4728/7045/4663/4688/4103/4104/7036 and many more.
"""
from __future__ import annotations
from typing import Optional
from datetime import datetime
from schema.unified_event import UnifiedEvent, ProcessInfo
from .base import BaseParser


SEVERITY_MAP: dict[int, tuple[int, str]] = {
    # (severity_score, kill_chain_stage)
    4624: (10, "initial_access"),    # Logon success
    4625: (30, "credential_access"), # Logon failure
    4648: (50, "lateral_movement"),  # Logon with explicit credentials
    4672: (40, "privilege_escalation"), # Special privileges
    4698: (60, "persistence"),       # Scheduled task created
    4699: (50, "defense_evasion"),   # Scheduled task deleted
    4700: (50, "persistence"),       # Scheduled task enabled
    4701: (30, "defense_evasion"),   # Scheduled task disabled
    4702: (60, "persistence"),       # Scheduled task updated
    4720: (50, "persistence"),       # User account created
    4728: (50, "privilege_escalation"), # Member added to global group
    4732: (60, "privilege_escalation"), # Member added to local group
    4756: (70, "privilege_escalation"), # Member added to universal group
    4768: (20, "credential_access"), # Kerberos TGT requested
    4769: (30, "credential_access"), # Kerberos service ticket
    4771: (40, "credential_access"), # Kerberos pre-auth failed
    4776: (30, "credential_access"), # NTLM auth attempt
    4663: (30, "collection"),        # Object access attempt
    4688: (20, "execution"),         # Process created
    4689: (10, "execution"),         # Process exited
    4698: (60, "persistence"),       # Scheduled task created
    4946: (40, "defense_evasion"),   # Windows Firewall rule added
    7045: (70, "persistence"),       # Service installed
    7036: (10, "execution"),         # Service state changed
    4103: (40, "execution"),         # PS module logging
    4104: (50, "execution"),         # PS script block
    4657: (40, "defense_evasion"),   # Registry value modified
    1102: (80, "defense_evasion"),   # Audit log cleared
    4719: (70, "defense_evasion"),   # System audit policy changed
}

MITRE_MAP: dict[int, list[str]] = {
    4625: ["T1110"],
    4648: ["T1550.002"],
    4672: ["T1134"],
    4698: ["T1053.005"],
    4720: ["T1136.001"],
    4728: ["T1098"],
    4732: ["T1098"],
    4769: ["T1558.003"],  # Kerberoasting
    4771: ["T1110"],
    4776: ["T1110.003"],
    4688: ["T1059"],
    4104: ["T1059.001"],
    4103: ["T1059.001"],
    7045: ["T1543.003"],
    1102: ["T1070.001"],
    4719: ["T1562.002"],
}

# PowerShell suspicious keywords
PS_SUSPICIOUS = {
    "invoke-mimikatz", "invoke-expression", "iex(", "downloadstring",
    "frombase64string", "net.webclient", "invoke-shellcommand",
    "reflection.assembly", "shellcode", "meterpreter", "-enc ",
    "-encodedcommand", "bypass", "hidden", "-windowstyle hidden",
    "invoke-powershelltcp", "nishang", "powercat", "amsiutils",
}


class WindowsEventParser(BaseParser):
    name = "windows_event"
    source_type = "endpoint"

    def can_parse(self, decoded: dict) -> bool:
        return (
            decoded.get("_format") in ("windows_xml", "json")
            and ("EventID" in decoded or "event_id" in decoded)
        ) or (
            decoded.get("_format") == "json"
            and decoded.get("winlog") is not None
        )

    def parse(self, decoded: dict) -> Optional[UnifiedEvent]:
        # Handle Winlogbeat format
        if "winlog" in decoded:
            decoded = self._flatten_winlogbeat(decoded)

        event_id = self._int(decoded, "EventID", "event_id", "EventId")
        if not event_id:
            return None

        ev = UnifiedEvent()
        ev.log_source = self.name
        ev.log_source_type = self.source_type
        ev.windows_event_id = event_id

        # Timestamp
        ts_str = self._str(decoded, "TimeCreated", "@timestamp", "timestamp", "time_created")
        ev.timestamp_utc = _parse_ts(ts_str)

        # Host
        ev.host_name = self._str(decoded, "Computer", "computer_name", "ComputerName")
        ev.windows_channel = self._str(decoded, "Channel")

        # Event-type-specific parsing
        self._parse_logon(decoded, ev, event_id)
        self._parse_process(decoded, ev, event_id)
        self._parse_powershell(decoded, ev, event_id)
        self._parse_service(decoded, ev, event_id)
        self._parse_account(decoded, ev, event_id)
        self._parse_scheduled_task(decoded, ev, event_id)

        # Severity and MITRE
        sev_score, kill_stage = SEVERITY_MAP.get(event_id, (5, None))
        ev.set_severity(sev_score)
        ev.kill_chain_stage = kill_stage
        ev.mitre_technique_ids = MITRE_MAP.get(event_id, [])
        ev.event_type = _event_type(event_id)
        ev.raw_log = decoded.get("_raw", str(decoded))

        return ev

    def _flatten_winlogbeat(self, d: dict) -> dict:
        wl = d.get("winlog", {})
        flat = {
            "EventID": wl.get("event_id"),
            "Computer": d.get("host", {}).get("name") if isinstance(d.get("host"), dict) else d.get("host"),
            "Channel": wl.get("channel"),
            "@timestamp": d.get("@timestamp"),
            "_raw": str(d),
        }
        flat.update(wl.get("event_data", {}))
        flat.update(wl.get("user", {}))
        return flat

    def _parse_logon(self, d: dict, ev: UnifiedEvent, eid: int) -> None:
        if eid not in (4624, 4625, 4648, 4672, 4768, 4769, 4771, 4776):
            return
        ev.user = self._str(d, "TargetUserName", "SubjectUserName", "user")
        ev.user_domain = self._str(d, "TargetDomainName", "SubjectDomainName")
        ev.user_sid = self._str(d, "TargetUserSid", "SubjectUserSid")
        ev.src_ip = self._str(d, "IpAddress", "ClientAddress") or None
        ev.event_type = "authentication"
        logon_type = self._str(d, "LogonType")
        if eid == 4624:
            ev.action = "logon_success"
            ev.outcome = "success"
        elif eid in (4625, 4771):
            ev.action = "logon_failure"
            ev.outcome = "failure"
        elif eid == 4648:
            ev.action = "explicit_credentials"
            ev.outcome = "success"
        elif eid == 4672:
            ev.action = "special_privileges_assigned"
            ev.outcome = "success"

    def _parse_process(self, d: dict, ev: UnifiedEvent, eid: int) -> None:
        if eid not in (4688, 4689):
            return
        ev.event_type = "process_creation" if eid == 4688 else "process_exit"
        ev.action = "process_created" if eid == 4688 else "process_exited"
        ev.outcome = "success"
        ev.user = self._str(d, "SubjectUserName", "TargetUserName")
        ev.user_domain = self._str(d, "SubjectDomainName")
        ev.process = ProcessInfo(
            name=self._str(d, "NewProcessName", "ProcessName"),
            pid=self._int(d, "NewProcessId", "ProcessId"),
            ppid=self._int(d, "ProcessId", "ParentProcessId"),
            command_line=self._str(d, "CommandLine"),
            executable=self._str(d, "NewProcessName"),
            hash_sha256=self._str(d, "FileHash", "Hash"),
            parent_name=self._str(d, "ParentProcessName"),
        )
        # Detect suspicious process names
        cmd = (ev.process.command_line or "").lower()
        proc = (ev.process.name or "").lower()
        if any(x in cmd or x in proc for x in ("mimikatz", "meterpreter", "cobalt", "beacon")):
            ev.set_severity(90)
            ev.tags.append("suspicious_process")

    def _parse_powershell(self, d: dict, ev: UnifiedEvent, eid: int) -> None:
        if eid not in (4103, 4104):
            return
        ev.event_type = "script_execution"
        ev.action = "powershell_execution"
        ev.outcome = "success"
        script = self._str(d, "ScriptBlockText", "Payload", "MessageNumber")
        ev.extra["script_block"] = script[:2048]
        score = 50
        script_lower = script.lower()
        for kw in PS_SUSPICIOUS:
            if kw in script_lower:
                score = max(score, 80)
                ev.tags.append(f"ps_suspicious:{kw[:20]}")
        ev.set_severity(score)
        ev.mitre_technique_ids = ["T1059.001"]
        ev.kill_chain_stage = "execution"

    def _parse_service(self, d: dict, ev: UnifiedEvent, eid: int) -> None:
        if eid not in (7045, 7036):
            return
        ev.event_type = "service_control"
        ev.action = "service_installed" if eid == 7045 else "service_state_changed"
        ev.outcome = "success"
        ev.extra["service_name"] = self._str(d, "ServiceName")
        ev.extra["service_type"] = self._str(d, "ServiceType")
        ev.extra["image_path"] = self._str(d, "ImagePath")

    def _parse_account(self, d: dict, ev: UnifiedEvent, eid: int) -> None:
        if eid not in (4720, 4728, 4732, 4756, 1102, 4719):
            return
        ev.event_type = "account_management"
        ev.user = self._str(d, "TargetUserName", "SubjectUserName")
        ev.user_domain = self._str(d, "TargetDomainName")
        if eid == 1102:
            ev.action = "audit_log_cleared"
            ev.outcome = "success"
            ev.tags.append("defense_evasion")

    def _parse_scheduled_task(self, d: dict, ev: UnifiedEvent, eid: int) -> None:
        if eid not in (4698, 4699, 4700, 4701, 4702):
            return
        ev.event_type = "scheduled_task"
        ev.extra["task_name"] = self._str(d, "TaskName")
        ev.extra["task_content"] = self._str(d, "TaskContent")[:512]
        ev.action = {4698: "task_created", 4699: "task_deleted",
                     4700: "task_enabled", 4701: "task_disabled", 4702: "task_updated"}.get(eid)
        ev.outcome = "success"


def _parse_ts(s: str) -> datetime:
    if not s:
        return datetime.utcnow()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s[:26], fmt)
        except ValueError:
            continue
    return datetime.utcnow()


def _event_type(eid: int) -> str:
    if eid in (4624, 4625, 4648, 4672, 4768, 4769, 4771, 4776):
        return "authentication"
    if eid in (4688, 4689):
        return "process_creation"
    if eid in (4103, 4104):
        return "script_execution"
    if eid in (7045, 7036):
        return "service_control"
    if eid in (4720, 4728, 4732, 4756, 1102, 4719):
        return "account_management"
    if eid in (4698, 4699, 4700, 4701, 4702):
        return "scheduled_task"
    if eid == 4663:
        return "file_access"
    if eid == 4657:
        return "registry_modification"
    return "windows_event"
