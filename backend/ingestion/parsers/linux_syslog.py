"""
Linux syslog parser — auth, sudo, ssh, cron, kernel, auditd, systemd.
"""
from __future__ import annotations
import re
from typing import Optional
from datetime import datetime
from schema.unified_event import UnifiedEvent, ProcessInfo
from .base import BaseParser

# SSH patterns
_SSH_FAILED = re.compile(r'Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)')
_SSH_SUCCESS = re.compile(r'Accepted (?:password|publickey) for (\S+) from ([\d.]+) port (\d+)')
_SSH_DISCONNECT = re.compile(r'Disconnected from (?:user (\S+) )?([\d.]+) port (\d+)')
_SSH_INVALID = re.compile(r'Invalid user (\S+) from ([\d.]+)')

# sudo patterns
_SUDO = re.compile(r'(\S+)\s+:\s+TTY=(\S+)\s*;\s*PWD=(\S*)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.*)')
_SUDO_FAIL = re.compile(r'(\S+)\s+:\s+authentication failure')

# su patterns
_SU = re.compile(r"su: (?:session opened|Successful su) for user (\S+) by (\S+)")

# Cron patterns
_CRON = re.compile(r'\((\S+)\) CMD \((.+)\)')

# Auditd
_AUDITD = re.compile(r'type=(\S+)\s+msg=audit\(([^)]+)\):\s*(.*)')

# OOM killer
_OOM = re.compile(r'Out of memory: Kill process (\d+) \((\S+)\)')

# iptables
_IPTABLES = re.compile(r'IN=(\S*) OUT=(\S*) MAC=(\S*) SRC=([\d.]+) DST=([\d.]+).*PROTO=(\S+).*DPT=(\d+)')


class LinuxSyslogParser(BaseParser):
    name = "linux_syslog"
    source_type = "endpoint"

    def can_parse(self, decoded: dict) -> bool:
        fmt = decoded.get("_format", "")
        return fmt in ("syslog_rfc3164", "syslog_rfc5424", "plain") or (
            fmt == "json" and decoded.get("host") and decoded.get("message")
        )

    def parse(self, decoded: dict) -> Optional[UnifiedEvent]:
        ev = UnifiedEvent()
        ev.log_source = self.name
        ev.log_source_type = self.source_type

        host = self._str(decoded, "host", "hostname", "Computer")
        process = self._str(decoded, "process", "program", "app-name")
        message = self._str(decoded, "message", "msg", "Message")
        ts_str = self._str(decoded, "timestamp_str", "@timestamp", "timestamp")

        ev.host_name = host or None
        ev.timestamp_utc = _parse_ts(ts_str)
        ev.raw_log = decoded.get("_raw", message)

        if not message:
            return None

        process_lower = process.lower()

        # Route by process name
        if "sshd" in process_lower:
            return self._parse_ssh(ev, message, process)
        if "sudo" in process_lower:
            return self._parse_sudo(ev, message, process)
        if "su" == process_lower.rstrip(":"):
            return self._parse_su(ev, message)
        if "cron" in process_lower:
            return self._parse_cron(ev, message, process)
        if "kernel" in process_lower or not process:
            return self._parse_kernel(ev, message)
        if "audit" in process_lower or message.startswith("type="):
            return self._parse_auditd(ev, message)
        if "useradd" in process_lower or "userdel" in process_lower or "usermod" in process_lower:
            return self._parse_user_mgmt(ev, message, process)

        # Generic syslog
        ev.event_type = "syslog"
        ev.extra["process"] = process
        ev.extra["message"] = message[:512]
        sev = decoded.get("syslog_severity", 6)
        ev.set_severity(max(0, (7 - int(sev)) * 10))
        return ev

    def _parse_ssh(self, ev: UnifiedEvent, msg: str, proc: str) -> UnifiedEvent:
        ev.event_type = "authentication"

        m = _SSH_FAILED.search(msg)
        if m:
            ev.user, ev.src_ip, _ = m.group(1), m.group(2), m.group(3)
            ev.action = "logon_failure"
            ev.outcome = "failure"
            ev.set_severity(35)
            ev.mitre_technique_ids = ["T1110"]
            ev.kill_chain_stage = "credential_access"
            return ev

        m = _SSH_SUCCESS.search(msg)
        if m:
            ev.user, ev.src_ip, _ = m.group(1), m.group(2), m.group(3)
            ev.action = "logon_success"
            ev.outcome = "success"
            ev.set_severity(15)
            ev.kill_chain_stage = "initial_access"
            return ev

        m = _SSH_INVALID.search(msg)
        if m:
            ev.user, ev.src_ip = m.group(1), m.group(2)
            ev.action = "invalid_user"
            ev.outcome = "failure"
            ev.set_severity(40)
            ev.mitre_technique_ids = ["T1110"]
            return ev

        ev.action = "ssh_event"
        ev.outcome = "unknown"
        ev.extra["message"] = msg[:256]
        return ev

    def _parse_sudo(self, ev: UnifiedEvent, msg: str, proc: str) -> UnifiedEvent:
        ev.event_type = "privilege_escalation"

        m = _SUDO.search(msg)
        if m:
            ev.user = m.group(1)
            ev.action = "sudo_command"
            ev.outcome = "success"
            ev.extra["sudo_user"] = m.group(4)
            ev.extra["command"] = m.group(5)[:256]
            ev.set_severity(45)
            ev.mitre_technique_ids = ["T1548.003"]
            ev.kill_chain_stage = "privilege_escalation"
            return ev

        m = _SUDO_FAIL.search(msg)
        if m:
            ev.user = m.group(1)
            ev.action = "sudo_failure"
            ev.outcome = "failure"
            ev.set_severity(55)
            return ev

        ev.action = "sudo_event"
        ev.extra["message"] = msg[:256]
        return ev

    def _parse_su(self, ev: UnifiedEvent, msg: str) -> UnifiedEvent:
        ev.event_type = "privilege_escalation"
        m = _SU.search(msg)
        if m:
            ev.extra["target_user"] = m.group(1)
            ev.user = m.group(2)
            ev.action = "su_success"
            ev.outcome = "success"
            ev.set_severity(40)
        else:
            ev.extra["message"] = msg[:256]
        return ev

    def _parse_cron(self, ev: UnifiedEvent, msg: str, proc: str) -> UnifiedEvent:
        ev.event_type = "scheduled_task"
        m = _CRON.search(msg)
        if m:
            ev.user = m.group(1)
            ev.extra["command"] = m.group(2)[:256]
            ev.action = "cron_execution"
            ev.outcome = "success"
            ev.set_severity(15)
            if any(x in m.group(2).lower() for x in ("curl", "wget", "python", "perl", "base64")):
                ev.set_severity(65)
                ev.tags.append("suspicious_cron")
                ev.mitre_technique_ids = ["T1053.003"]
        else:
            ev.extra["message"] = msg[:256]
        return ev

    def _parse_kernel(self, ev: UnifiedEvent, msg: str) -> UnifiedEvent:
        ev.event_type = "kernel"
        m = _OOM.search(msg)
        if m:
            ev.extra["oom_pid"] = m.group(1)
            ev.extra["oom_process"] = m.group(2)
            ev.action = "oom_kill"
            ev.outcome = "success"
            ev.set_severity(20)
        m = _IPTABLES.search(msg)
        if m:
            ev.event_type = "network"
            ev.src_ip = m.group(4)
            ev.dest_ip = m.group(5)
            ev.extra["proto"] = m.group(6)
            ev.extra["dst_port"] = m.group(7)
            ev.action = "firewall_drop"
            ev.outcome = "denied"
        ev.extra["message"] = msg[:256]
        return ev

    def _parse_auditd(self, ev: UnifiedEvent, msg: str) -> UnifiedEvent:
        ev.event_type = "audit"
        m = _AUDITD.search(msg)
        if m:
            ev.extra["audit_type"] = m.group(1)
            ev.extra["audit_msg"] = m.group(3)[:256]
            if m.group(1) == "EXECVE":
                ev.event_type = "process_creation"
                ev.action = "execve"
                ev.set_severity(25)
            elif m.group(1) == "USER_AUTH":
                ev.event_type = "authentication"
        return ev

    def _parse_user_mgmt(self, ev: UnifiedEvent, msg: str, proc: str) -> UnifiedEvent:
        ev.event_type = "account_management"
        ev.action = proc.lower().rstrip(":")
        ev.outcome = "success"
        ev.set_severity(50)
        ev.mitre_technique_ids = ["T1136.001"]
        ev.extra["message"] = msg[:256]
        return ev


def _parse_ts(s: str) -> datetime:
    if not s:
        return datetime.utcnow()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ",
        "%b %d %H:%M:%S", "%b  %d %H:%M:%S"
    ):
        try:
            dt = datetime.strptime(s[:26].strip(), fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.utcnow().year)
            return dt
        except ValueError:
            continue
    return datetime.utcnow()
