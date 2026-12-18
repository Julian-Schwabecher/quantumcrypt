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
    rule: str = ""
    material: str = ""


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
    suppressed_notes: list[str] = field(default_factory=list)
    detail: str = ""
    material: str = ""
    baseline_note: str = ""
    outside_baseline: bool = False
    hybrid_offered: bool = False

    def lines(self, sources: set[str] | None = None) -> int:
        """Distinct places this asset was seen, optionally only by the named detectors."""
        seen = {
            (occurrence.path, occurrence.line)
            for occurrence in self.occurrences
            if sources is None or occurrence.source_tool in sources
        }
        return len(seen)


@dataclass
class DetectorStatus:
    name: str
    state: str
    detail: str
    finding_count: int = 0


@dataclass
class Coverage:
    """What the local detectors read, and what they had no rules for."""

    languages: dict[str, int] = field(default_factory=dict)
    uncovered: dict[str, int] = field(default_factory=dict)
    configs: int = 0
    key_files: int = 0
    oversized: int = 0
    listing: str = "walk"
    skipped_dirs: list[str] = field(default_factory=list)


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
    mode: str = "source"
    coverage: Coverage | None = None
    stale_baseline: list[str] = field(default_factory=list)
    sarif_prefix: str = ""
    require_hybrid: bool = False
