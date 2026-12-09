"""Turn raw detector hits into deduplicated, classified, ranked assets."""

from __future__ import annotations

import uuid
from collections import defaultdict
from pathlib import Path

from pqcscan.classify import classify
from pqcscan.model import CONFIDENCE_RANK, Asset, Location, Occurrence, RawFinding
from pqcscan.rank import apply_rank, component_of, effort_for, infer_context
from pqcscan.suppress import acknowledgement, inline_decision

_NAMESPACE = uuid.NAMESPACE_URL


def relativize(root: Path, location: Location) -> Location:
    if location.kind != "file" or not location.path:
        return location
    path = Path(location.path)
    if path.is_absolute():
        try:
            path = path.resolve().relative_to(root.resolve())
        except ValueError:
            suffix = path.as_posix().lstrip("/")
            if suffix and (root / suffix).exists():
                path = Path(suffix)
    text = path.as_posix()
    if text.startswith("./"):
        text = text[2:]
    return Location(
        kind=location.kind,
        path=text,
        line=location.line,
        package=location.package,
        host=location.host,
        symbol=location.symbol,
    )


def location_key(location: Location) -> str:
    if location.kind == "package":
        return f"package:{location.package}"
    if location.kind == "host":
        return f"host:{location.host}:{location.symbol}"
    return f"file:{location.path}"


def location_label(location: Location) -> str:
    if location.kind == "package":
        return short_package(location.package)
    if location.kind == "host":
        return location.host
    return location.path


def short_package(package: str) -> str:
    if package.startswith("pkg:"):
        return package.split("@", 1)[0]
    if "|" in package:
        package = package.split("|", 1)[0]
    if package.startswith("crypto/"):
        tail = package.split("@", 1)[0]
        return tail.rsplit("/", 1)[-1]
    return package


def stable_id(canonical: str, primitive: str, key: str) -> str:
    payload = f"pqcscan:{canonical}|{primitive}|{key}"
    return "urn:uuid:" + str(uuid.uuid5(_NAMESPACE, payload))


def assemble(
    findings: list[RawFinding],
    root: Path,
    baseline_entries: list[dict[str, str]] | None = None,
) -> tuple[list[Asset], list[str]]:
    warnings: list[str] = []
    cache: dict[Path, list[str]] = {}
    grouped: dict[tuple[str, bool], list[_Described]] = defaultdict(list)
    for finding in findings:
        location = relativize(root, finding.location)
        verdict = classify(
            finding.algorithm,
            primitive_hint=finding.primitive_hint,
            key_size=finding.key_size,
            curve=finding.curve,
            mode=finding.mode,
        )
        decision = inline_decision(root, location, cache)
        if decision.malformed and location.path:
            warnings.append(
                f"{location.path}:{location.line} has a pqcscan ignore without a reason; the finding was kept."
            )
        described = _Described(finding, location, verdict, decision.suppressed, decision.reason)
        grouped[(described.group_key(), decision.suppressed)].append(described)

    assets: list[Asset] = []
    live_refs: set[str] = set()
    pending_suppressed: list[Asset] = []
    for (_group_key, suppressed), items in grouped.items():
        asset = _merge(items, root, suppressed)
        if suppressed:
            pending_suppressed.append(asset)
        else:
            live_refs.add(asset.bom_ref)
            assets.append(asset)
    live = {asset.bom_ref: asset for asset in assets}
    for asset in sorted(pending_suppressed, key=lambda item: item.bom_ref):
        keeper = live.get(asset.bom_ref)
        if keeper is None:
            assets.append(asset)
            continue
        for occurrence in asset.occurrences:
            where = f"{occurrence.path}:{occurrence.line}" if occurrence.line else occurrence.path
            note = f"{where} ({asset.suppression_reason})"
            keeper.suppressed_notes.append(note)
            warnings.append(f"{where} suppressed: {asset.suppression_reason}")
        keeper.suppressed_notes.sort()

    entries = baseline_entries or []
    for asset in assets:
        reason = acknowledgement(entries, asset.bom_ref, asset.canonical, asset.location_label)
        if reason and not asset.suppressed:
            asset.acknowledged = True
            asset.acknowledge_reason = reason
        apply_rank(asset)

    assets.sort(key=lambda asset: (-asset.risk_score, asset.canonical, asset.location_label, asset.primitive, asset.bom_ref))
    return assets, _unique(warnings)


class _Described:
    def __init__(self, finding: RawFinding, location: Location, verdict, suppressed: bool, reason: str) -> None:
        self.finding = finding
        self.location = location
        self.verdict = verdict
        self.suppressed = suppressed
        self.reason = reason

    def group_key(self) -> str:
        return f"{self.verdict.canonical}|{self.verdict.primitive}|{location_key(self.location)}"


def _merge(items: list[_Described], root: Path, suppressed: bool) -> Asset:
    items = sorted(items, key=lambda item: (item.location.path, item.location.line or 0, item.finding.source_tool, item.finding.algorithm))
    first = items[0]
    verdict = first.verdict
    location = first.location
    confidence = max(items, key=lambda item: CONFIDENCE_RANK.get(item.finding.confidence, 0)).finding.confidence
    sources = sorted({item.finding.source_tool for item in items})
    occurrences = sorted(
        (
            Occurrence(
                path=_occurrence_path(item.location),
                line=item.location.line,
                source_tool=item.finding.source_tool,
                snippet=item.finding.snippet.strip(),
            )
            for item in items
        ),
        key=lambda item: (item.path, item.line or 0, item.source_tool, item.snippet),
    )
    # Unique occurrences so the same line from one tool is not repeated.
    unique_occ: list[Occurrence] = []
    seen: set[tuple[str, int | None, str]] = set()
    for occurrence in occurrences:
        marker = (occurrence.path, occurrence.line, occurrence.source_tool)
        if marker in seen:
            continue
        seen.add(marker)
        unique_occ.append(occurrence)
    key_size = next((item.finding.key_size for item in items if item.finding.key_size), None)
    if verdict.rule_id in {"aes-128", "aes-256"} and verdict.parameter_set.isdigit():
        key_size = int(verdict.parameter_set)
    curve = next((item.verdict.curve for item in items if item.verdict.curve), "")
    mode = next((item.verdict.mode for item in items if item.verdict.mode), "")
    context = ""
    for item in items:
        candidate = infer_context(item.location, item.finding.snippet, item.finding.context)
        if _CONTEXT_RANK.get(candidate, 0) > _CONTEXT_RANK.get(context, 0):
            context = candidate
    subject = next((item.finding.subject for item in items if item.finding.subject), "")
    not_after = next((item.finding.not_valid_after for item in items if item.finding.not_valid_after), "")
    not_before = next((item.finding.not_valid_before for item in items if item.finding.not_valid_before), "")
    asset_type = first.finding.asset_type or "algorithm"
    if any(item.finding.asset_type == "protocol" for item in items):
        asset_type = "protocol"
    if any(item.finding.asset_type == "certificate" for item in items):
        asset_type = "certificate"
    label = location_label(location)
    identity = location_key(location)
    effort = effort_for(verdict.effort, location, verdict.classification)
    reason = next((item.reason for item in items if item.reason), "")
    observed = sorted({item.verdict.observed for item in items})[0]
    if location.kind == "package" and str(location.package).startswith("pkg:"):
        component = short_package(location.package)
    elif location.kind == "package":
        component = root.name or "unassigned"
    else:
        component = component_of(location, root.name)
    asset = Asset(
        bom_ref=stable_id(verdict.canonical, verdict.primitive, identity),
        canonical=verdict.canonical,
        primitive=verdict.primitive,
        classification=verdict.classification,
        key_size=key_size,
        parameter_set=verdict.parameter_set,
        oid=verdict.oid,
        curve=curve,
        mode=mode,
        confidence=confidence,
        sources=sources,
        occurrences=unique_occ,
        location_kind=location.kind,
        location_label=label,
        context=context,
        effort=effort,
        risk_score=0,
        risk_band="info",
        component=component,
        rule_id=verdict.rule_id,
        rule_source=verdict.source,
        asset_type=asset_type,
        suppressed=suppressed,
        suppression_reason=reason if suppressed else "",
        acknowledged=False,
        acknowledge_reason="",
        observed_name=observed,
        subject=subject,
        not_valid_after=not_after,
        not_valid_before=not_before,
        classical_note=verdict.classical_note,
    )
    return asset


_CONTEXT_RANK = {"": 0, "data-at-rest": 1, "auth-signing": 2, "long-lived": 3, "tls-ingress": 4}


def _occurrence_path(location: Location) -> str:
    if location.kind == "file":
        return location.path
    return location_label(location)


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        ordered.append(item)
    return ordered
