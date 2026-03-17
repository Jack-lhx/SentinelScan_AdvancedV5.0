from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ParamValue = str | list[str]


@dataclass(slots=True)
class EvidenceOffset:
    start: int
    end: int


@dataclass(slots=True)
class ScanProgressEvent:
    phase: str
    message: str
    url: str = ""
    param: str = ""


@dataclass(slots=True)
class ScanTargetConfig:
    url: str
    method: str = "GET"
    params: dict[str, ParamValue] = field(default_factory=dict)
    body: str = ""
    json_body: dict[str, Any] | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    timeout_s: float = 10.0
    delay_s: float = 0.0
    skip_dom: bool = False
    follow_redirects: bool = True
    encoding: str | None = None
    enable_ai_bypass: bool = False


@dataclass(slots=True)
class ScanFinding:
    url: str
    method: str
    param: str
    payload: str
    confidence: int
    efficiency: int
    reflection_type: str
    waf_name: str
    response_status: int | None
    vulnerable_context_snippet: str
    evidence_offsets: list[EvidenceOffset] = field(default_factory=list)
    is_ai_bypassed: bool = False
    ai_remediation_markdown: str = ""
    analyst_notes_markdown: str = ""


@dataclass(slots=True)
class ScanSummary:
    url: str
    findings_count: int
    cancelled: bool
    errors: list[str] = field(default_factory=list)
