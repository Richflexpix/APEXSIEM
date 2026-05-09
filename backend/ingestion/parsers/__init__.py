from .windows_event import WindowsEventParser
from .linux_syslog import LinuxSyslogParser
from .nginx import NginxParser
from .generic_json import GenericJsonParser
from .base import BaseParser

ALL_PARSERS: list[BaseParser] = [
    WindowsEventParser(),
    LinuxSyslogParser(),
    NginxParser(),
    GenericJsonParser(),  # fallback — must be last
]
