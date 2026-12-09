"""Shared records. Detection stays in detectors; these types carry facts forward."""

from __future__ import annotations

from dataclasses import dataclass, field


CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}

PRIMITIVES = {
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "other",
    "unknown",
}


@dataclass(frozen=True)
class Location:
    kind: str
    path: str = ""
    line: int | None = None
    package: str = ""
    host: str = ""
    symbol: str = ""


@dataclass(frozen=True)
class RawFinding:
    algorithm: str
    location: Location
    source_tool: str
    confidence: str = "medium"
    primitive_hint: str = ""
    key_size: int | None = None
    snippet: str = ""
    context: str = ""
    asset_type: str = "algorithm"
    curve: str = ""
    mode: str = ""
    detail: str = ""
    subject: str = ""
    not_valid_after: str = ""
    not_valid_before: str = ""


@dataclass(frozen=True)
class Occurrence:
    path: str
    line: int | None
    source_tool: str
    snippet: str


@dataclass
class Asset:
    bom_ref: str
    canonical: str
    primitive: str
    classification: str
    key_size: int | None
    parameter_set: str
    oid: str | None
    curve: str
    mode: str
    confidence: str
    sources: list[str]
    occurrences: list[Occurrence]
    location_kind: str
    location_label: str
    context: str
    effort: str
    risk_score: int
    risk_band: str
    component: str
    rule_id: str
    rule_source: str
    asset_type: str
    suppressed: bool
    suppression_reason: str
    acknowledged: bool
    acknowledge_reason: str
    observed_name: str
    subject: str = ""
    not_valid_after: str = ""
    not_valid_before: str = ""
    classical_note: str = ""
    message: str = ""
    suppressed_notes: list[str] = field(default_factory=list)


@dataclass
class DetectorStatus:
    name: str
    state: str
    detail: str
    finding_count: int = 0


@dataclass
class ScanResult:
    root_name: str
    assets: list[Asset]
    statuses: list[DetectorStatus]
    warnings: list[str] = field(default_factory=list)
    suggestions: str = ""
    explanations: dict[str, str] = field(default_factory=dict)
    baseline_present: bool = False
    exit_code: int = 0
