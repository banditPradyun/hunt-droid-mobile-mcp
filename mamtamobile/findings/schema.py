"""Findings + traffic + app-map schemas.

The ``Finding``/``AttackChain`` models are ported from ``scout/scout/scan/schemas.py``
(the loose coercion behaviour is kept: a small local model that returns a
structured object/array where a string was expected is coerced to human-meaningful
text rather than rejected). ``Finding`` gains a ``source`` discriminator and an
``evidence_refs`` map so a dynamic finding can point at the traffic entry,
screenshot, and logcat that back it.
"""
from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
CONFIDENCES = ("high", "medium", "low")
# Which pipeline stage produced a finding.
SOURCES = ("static", "explorer", "passive", "active", "validation", "bizlogic", "forensics")
# Whether a finding was executed+confirmed, or is a candidate that was NOT executed
# (e.g. a destructive business-logic abuse withheld by the safety gate).
STATUSES = ("confirmed", "candidate")

_TEXT_KEYS = ("code", "snippet", "source", "evidence", "text", "value", "content")


def _object_to_text(o: dict[str, Any]) -> str:
    for k in _TEXT_KEYS:
        val = o.get(k)
        if isinstance(val, str) and val.strip():
            file = o["file"] if isinstance(o.get("file"), str) else (
                o["class"] if isinstance(o.get("class"), str) else ""
            )
            line = str(o["line"]) if o.get("line") is not None else ""
            header = f"{file}{(':' + line) if line else ''}\n" if file else ""
            return header + val
    return json.dumps(o, indent=2)


def loose_text(v: Any, default: str = "") -> str:
    if v is None:
        return default
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return "\n".join(x if isinstance(x, str) else json.dumps(x) for x in v)
    if isinstance(v, dict):
        return _object_to_text(v)
    return str(v)


def loose_string_array(v: Any) -> list[str]:
    arr = v if isinstance(v, list) else ([] if v is None else [v])
    return [x if isinstance(x, str) else ("" if x is None else json.dumps(x)) for x in arr]


def _catch(value: Any, allowed: tuple[str, ...], fallback: str) -> str:
    return value if isinstance(value, str) and value in allowed else fallback


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str = ""
    severity: str = "LOW"
    title: str = ""
    category: str = ""
    component: str = ""
    method: str = ""
    description: str = ""
    evidence: str = ""
    data_flow: str = ""
    attack_scenario: str = ""
    poc: str = ""
    remediation: str = ""
    confidence: str = "low"
    cwe: str = ""

    # --- dynamic additions ---
    # Which pipeline stage produced this finding.
    source: str = "passive"
    # confirmed (executed + oracle fired) vs candidate (not executed / unconfirmed).
    status: str = "confirmed"
    # For dynamic findings: the endpoint/URL (passive/active) this concerns.
    endpoint: str = ""
    # Structured pointers to backing evidence: {"traffic_id":…, "screenshot":…,
    # "logcat":…, "request":…, "response":…}. Kept as free-form so each stage
    # records whatever it has.
    evidence_refs: dict[str, Any] = Field(default_factory=dict)

    @field_validator(
        "id", "title", "category", "component", "method", "description",
        "evidence", "data_flow", "attack_scenario", "poc", "remediation", "cwe",
        "endpoint",
        mode="before",
    )
    @classmethod
    def _coerce_text(cls, v: Any) -> str:
        return loose_text(v)

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, v: Any) -> str:
        return _catch(v, SEVERITIES, "LOW")

    @field_validator("confidence", mode="before")
    @classmethod
    def _coerce_confidence(cls, v: Any) -> str:
        return _catch(v, CONFIDENCES, "low")

    @field_validator("source", mode="before")
    @classmethod
    def _coerce_source(cls, v: Any) -> str:
        return _catch(v, SOURCES, "passive")

    @field_validator("status", mode="before")
    @classmethod
    def _coerce_status(cls, v: Any) -> str:
        return _catch(v, STATUSES, "confirmed")


class AttackChain(BaseModel):
    model_config = ConfigDict(extra="allow")

    chain_id: str = ""
    title: str = ""
    severity: str = "HIGH"
    steps: list[str] = []
    data_flow: str = ""
    impact: str = ""
    components_involved: list[str] = []
    poc: str = ""

    @field_validator("chain_id", "title", "data_flow", "impact", "poc", mode="before")
    @classmethod
    def _coerce_text(cls, v: Any) -> str:
        return loose_text(v)

    @field_validator("steps", "components_involved", mode="before")
    @classmethod
    def _coerce_arr(cls, v: Any) -> list[str]:
        return loose_string_array(v)

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, v: Any) -> str:
        return _catch(v, ("CRITICAL", "HIGH"), "HIGH")


# --------------------------------------------------------------------------- #
# Validation — the two-phase (static then dynamic) verdict per finding.
# Ported from scout/scout/scan/schemas.py.
# --------------------------------------------------------------------------- #
STATIC_VERDICTS = ("confirmed", "overstated", "false_positive")
DYNAMIC_STATUSES = ("validated", "not_reproduced", "inconclusive", "no_device")
SCREEN_VERDICTS = ("worked", "not_worked", "unclear", "")


class ValidationResult(BaseModel):
    """One finding's validation outcome — static (re-read code) + dynamic (on device).

    Lenient like the other models; the verdict fields are clamped to allowed values
    so the report can trust them.
    """
    model_config = ConfigDict(extra="allow")

    finding_id: str = ""
    title: str = ""
    original_severity: str = ""
    validated_severity: str = ""
    static_verdict: str = "confirmed"
    code_evidence: str = ""
    dynamic_status: str = "no_device"
    poc_run: str = ""
    live_evidence: str = ""
    screen_verdict: str = ""
    screen_evidence: str = ""
    notes: str = ""

    @field_validator("finding_id", "title", "original_severity", "validated_severity",
                     "code_evidence", "poc_run", "live_evidence", "screen_evidence", "notes",
                     mode="before")
    @classmethod
    def _coerce_text(cls, v: Any) -> str:
        return loose_text(v)

    @field_validator("static_verdict", mode="before")
    @classmethod
    def _coerce_static(cls, v: Any) -> str:
        return _catch(v, STATIC_VERDICTS, "confirmed")

    @field_validator("dynamic_status", mode="before")
    @classmethod
    def _coerce_dynamic(cls, v: Any) -> str:
        return _catch(v, DYNAMIC_STATUSES, "no_device")

    @field_validator("screen_verdict", mode="before")
    @classmethod
    def _coerce_screen(cls, v: Any) -> str:
        return _catch(v, SCREEN_VERDICTS, "")


class ValidationReport(BaseModel):
    model_config = ConfigDict(extra="allow")

    scan_id: str = ""
    device: str | None = None
    results: list[ValidationResult] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)


class TrafficEntry(BaseModel):
    """One captured request/response pair, tagged with the exploration context.

    Written by the mitmproxy addon; consumed by the passive + active scanners.
    """
    model_config = ConfigDict(extra="allow")

    id: str = ""
    scan_id: str = ""
    ts: float = 0.0
    # Which subgoal/screen was active when this fired (from the explorer event
    # stream) — the mobile analog of Playwright's request→page correlation.
    screen: str = ""
    # Which authenticated account (identity label) was active when this fired —
    # set by the multi-account explore loop so the cross-user correlation engine
    # can group traffic per user. Empty for single-account scans.
    identity: str = ""
    method: str = "GET"
    url: str = ""
    host: str = ""
    scheme: str = "https"
    req_headers: dict[str, str] = Field(default_factory=dict)
    req_body: str = ""
    status: int = 0
    resp_headers: dict[str, str] = Field(default_factory=dict)
    resp_body: str = ""
    # True if the connection was TLS-intercepted (vs plaintext HTTP).
    tls: bool = True


class AppMap(BaseModel):
    """Structured Phase-2 exploration result — MobileRun ``output_model``.

    The explorer fills this as it drives the app; the Refiner reads ``discoveries``
    to expand Phase-3 subtasks (one per discovered module), exactly as Mamta's
    Refiner expands from a phase's ``DISCOVERIES:`` section.
    """
    model_config = ConfigDict(extra="allow")

    package: str = ""
    screens: list[str] = Field(default_factory=list)
    forms: list[dict[str, Any]] = Field(default_factory=list)
    deeplinks: list[str] = Field(default_factory=list)
    webviews: list[str] = Field(default_factory=list)
    endpoints: list[str] = Field(default_factory=list)
    discoveries: list[str] = Field(default_factory=list)
