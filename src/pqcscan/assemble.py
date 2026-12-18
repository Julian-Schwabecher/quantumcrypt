"""Turn raw detector hits into deduplicated, classified, ranked assets."""

from __future__ import annotations

import uuid
from collections import defaultdict
from pathlib import Path

from pqcscan.classify import classify
from pqcscan.model import CONFIDENCE_RANK, Asset, Location, Occurrence, RawFinding
from pqcscan.rank import apply_rank, component_of, effort_for, infer_context
from pqcscan.suppress import Baseline, inline_decision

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
    baseline: Baseline | list[dict] | None = None,
    ran: set[str] | None = None,
) -> tuple[list[Asset], list[str]]:
    """Classify, merge, and rank. `baseline` may be a loaded file or a bare list of entries."""
    if isinstance(baseline, list):
        baseline = Baseline(present=True, entries=[{"occurrences": None, **entry} for entry in baseline])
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

    if baseline is not None:
        apply_baseline(assets, baseline, ran)
    for asset in assets:
        apply_rank(asset)

    assets.sort(key=lambda asset: (-asset.risk_score, asset.canonical, asset.location_label, asset.primitive, asset.bom_ref))
    return assets, _unique(warnings)


def apply_baseline(assets: list[Asset], baseline: Baseline, ran: set[str] | None = None) -> list[str]:
    """Mark the findings the baseline already names. Returns the entries that match nothing.

    A match is by id. When the entry carries a count, a finding seen in more
    places than that count is not acknowledged: something was added to a file
    the baseline already lists. A finding that only a detector absent at
    baseline time can see is set apart, because nothing says it is new.
    """
    recorded = baseline.detectors
    fresh = (ran - recorded) if ran is not None and recorded is not None else set()
    matched: set[str] = set()
    for asset in assets:
        entry = baseline.entry(asset.bom_ref)
        if entry is None:
            if (
                baseline.present
                and fresh
                and not asset.suppressed
                and asset.classification == "quantum-vulnerable"
                and set(asset.sources) <= fresh
            ):
                asset.outside_baseline = True
                asset.baseline_note = (
                    f"Seen only by {', '.join(sorted(asset.sources))}, which did not run when the baseline was written."
                )
            continue
        matched.add(entry["id"])
        if asset.suppressed:
            continue
        limit = entry.get("occurrences")
        now = asset.lines(recorded) if recorded else asset.lines()
        if limit is not None and now > limit:
            asset.baseline_note = (
                f"The baseline names {limit} place(s) for this finding in this file. This scan sees {now}."
            )
            continue
        asset.acknowledged = True
        asset.acknowledge_reason = entry["reason"]
    stale = []
    for entry in baseline.entries:
        if entry["id"] in matched:
            continue
        name = " ".join(part for part in (entry.get("algorithm", ""), entry.get("primitive", "")) if part)
        stale.append(f"{name or 'entry'} at {entry.get('location') or entry['id']}")
    return sorted(stale)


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
    # One asset can hold several sizes or curves. The row shows the weakest, so the
    # Canadian size step is never hidden behind a stronger neighbour in the same file.
    verdict = min(items, key=_weakness).verdict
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
    sizes = [item.finding.key_size for item in items if item.finding.key_size]
    key_size = min(sizes) if sizes else None
    if verdict.rule_id in {"aes-128", "aes-256"} and verdict.parameter_set.isdigit():
        key_size = int(verdict.parameter_set)
    curve = verdict.curve or next((item.verdict.curve for item in items if item.verdict.curve), "")
    mode = next((item.verdict.mode for item in items if item.verdict.mode), "")
    context = ""
    for item in items:
        candidate = infer_context(item.location, item.finding.snippet, item.finding.context)
        if _CONTEXT_RANK.get(candidate, 0) > _CONTEXT_RANK.get(context, 0):
            context = candidate
    material = next((item.finding.material for item in items if item.finding.material), "")
    subject = next((item.finding.subject for item in items if item.finding.subject), "")
    not_after = next((item.finding.not_valid_after for item in items if item.finding.not_valid_after), "")
    not_before = next((item.finding.not_valid_before for item in items if item.finding.not_valid_before), "")
    asset_type = first.finding.asset_type or "algorithm"
    if any(item.finding.asset_type == "protocol" for item in items):
        asset_type = "protocol"
    if any(item.finding.asset_type == "certificate" for item in items):
        asset_type = "certificate"
    if asset_type not in {"algorithm", "certificate", "protocol", "related-crypto-material"}:
        asset_type = "algorithm"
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
        detail=_detail(location, asset_type, material),
        material=material,
        hybrid_offered=all(item.finding.detail == "hybrid-offered" for item in items),
    )
    return asset


_SHORT_CURVE = ("160", "192", "224", "sect")


def _weakness(item: _Described) -> tuple[int, int]:
    """Sort key: a visible small size or a curve ITSP.40.111 drops first comes first."""
    verdict = item.verdict
    if verdict.curve:
        folded = verdict.curve.lower()
        return (0, 0) if any(mark in folded for mark in _SHORT_CURVE) else (1, 0)
    size = item.finding.key_size
    if size is None and verdict.parameter_set.isdigit():
        size = int(verdict.parameter_set)
    if size is not None:
        return (1, size)
    return (2, 0)


def _detail(location: Location, asset_type: str, material: str) -> str:
    """What the finding is, when the place alone does not say: a listener has many facts."""
    symbol = location.symbol
    if symbol.startswith("certificate-"):
        return symbol.replace("-", " ")
    if symbol.startswith("group"):
        return "group"
    if material:
        return material.replace("-", " ")
    if asset_type == "certificate":
        return "certificate"
    return ""


_CONTEXT_RANK = {"": 0, "ssh": 1, "data-at-rest": 2, "auth-signing": 3, "long-lived": 4, "tls-ingress": 5}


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
