"""Base parser class — all parsers implement this interface."""
from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Optional
from schema.unified_event import UnifiedEvent


class BaseParser(ABC):
    name: str = "base"
    source_type: str = "generic"

    @abstractmethod
    def can_parse(self, decoded: dict) -> bool:
        """Return True if this parser can handle the decoded record."""
        ...

    @abstractmethod
    def parse(self, decoded: dict) -> Optional[UnifiedEvent]:
        """Parse decoded record into a UnifiedEvent. Return None on failure."""
        ...

    def _str(self, d: dict, *keys: str, default: str = "") -> str:
        for k in keys:
            v = d.get(k)
            if v is not None:
                return str(v).strip()
        return default

    def _int(self, d: dict, *keys: str, default: int = 0) -> int:
        for k in keys:
            v = d.get(k)
            if v is not None:
                try:
                    return int(v)
                except (ValueError, TypeError):
                    continue
        return default
