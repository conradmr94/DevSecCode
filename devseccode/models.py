from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Location:
    path: str
    start_line: int | None = None
    end_line: int | None = None
    start_col: int | None = None
    end_col: int | None = None


@dataclass(frozen=True)
class Finding:
    tool: str
    category: str  # secrets|sast|iac|deps
    rule_id: str
    severity: str  # info|low|medium|high|critical
    message: str
    fingerprint: str
    location: Location | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ScanResults:
    tool_versions: dict[str, str]
    findings: list[Finding]
    errors: list[str]
