"""Inline ignore comments and the baseline file.

An inline ignore drops a finding. A baseline entry keeps the finding visible and
removes it from the "new" set that fails CI. Both require a reason.

The baseline also records how many places each finding was seen in and which
detectors ran. That is what lets a later scan tell a second RSA call in an
already-listed file from the first one, and tell a new use from a use that only
a detector missing at baseline time can see.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from pqcscan.model import Location

BASELINE_NAME = ".pqcscan-baseline.json"
BASELINE_VERSION = 2

_DIRECTIVE = re.compile(r"pqcscan:\s*ignore(-next-line)?\b", re.IGNORECASE)
_REASON = re.compile(
    r"""reason\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s#]+))""",
    re.IGNORECASE,
)


class InlineDecision:
    def __init__(self, suppressed: bool, reason: str, malformed: bool) -> None:
        self.suppressed = suppressed
        self.reason = reason
        self.malformed = malformed


@dataclass
class Baseline:
    present: bool = False
    entries: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # None when the file does not say. A version 1 file never does.
    detectors: set[str] | None = None
    written_by: str = ""

    def entry(self, bom_ref: str) -> dict | None:
        for entry in self.entries:
            if entry["id"] == bom_ref:
                return entry
        return None


def parse_directive(text: str) -> tuple[str, str]:
    match = _DIRECTIVE.search(text)
    if not match:
        return "", ""
    kind = "next" if match.group(1) else "line"
    reason_match = _REASON.search(text, match.end())
    if not reason_match:
        return kind, ""
    reason = next(group for group in reason_match.groups() if group)
    return kind, reason.strip()


def inline_decision(root: Path, location: Location, cache: dict[Path, list[str]]) -> InlineDecision:
    if location.kind != "file" or not location.line:
        return InlineDecision(False, "", False)
    path = Path(location.path)
    if not path.is_absolute():
        path = root / location.path
    lines = cache.get(path)
    if lines is None:
        if not path.is_file():
            cache[path] = []
            lines = []
        else:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            cache[path] = lines
    index = location.line - 1
    if index < 0 or index >= len(lines):
        return InlineDecision(False, "", False)
    if index > 0:
        kind, reason = parse_directive(lines[index - 1])
        if kind == "next":
            if reason:
                return InlineDecision(True, reason, False)
            return InlineDecision(False, "", True)
    kind, reason = parse_directive(lines[index])
    if kind == "line":
        if reason:
            return InlineDecision(True, reason, False)
        return InlineDecision(False, "", True)
    return InlineDecision(False, "", False)


def read_baseline(path: Path | None) -> Baseline:
    if path is None or not path.exists():
        return Baseline()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"Baseline {path} must be a JSON object.")
    entries = payload.get("suppressions", [])
    if not isinstance(entries, list):
        raise ValueError(f"Baseline {path} field 'suppressions' must be a list.")
    baseline = Baseline(present=True, written_by=str(payload.get("generated_by") or "").strip())
    detectors = payload.get("detectors")
    if isinstance(detectors, list):
        baseline.detectors = {str(item) for item in detectors}
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            baseline.warnings.append(f"Baseline entry {index} is not an object; ignored.")
            continue
        reason = str(entry.get("reason", "")).strip()
        identifier = str(entry.get("id", "")).strip()
        if not reason or not identifier:
            baseline.warnings.append(
                f"Baseline entry {index} needs both id and reason; it does not acknowledge anything."
            )
            continue
        count = entry.get("occurrences")
        baseline.entries.append(
            {
                "id": identifier,
                "reason": reason,
                "algorithm": str(entry.get("algorithm", "")).strip(),
                "primitive": str(entry.get("primitive", "")).strip(),
                "location": str(entry.get("location", "")).strip(),
                # None means the entry does not limit how many places the finding is seen in.
                "occurrences": count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else None,
            }
        )
    return baseline


def load_baseline(path: Path | None) -> tuple[bool, list[dict], list[str]]:
    """Return (file exists, valid entries, warnings)."""
    baseline = read_baseline(path)
    return baseline.present, baseline.entries, baseline.warnings


def dump_baseline(entries: list[dict], *, detectors: list[str] | None = None, written_by: str = "") -> str:
    rows = []
    for item in sorted(entries, key=lambda item: (item["id"], item.get("location", ""))):
        row = {key: value for key, value in item.items() if value not in (None, "")}
        rows.append(row)
    payload: dict = {"version": BASELINE_VERSION, "suppressions": rows}
    if detectors is not None:
        payload["detectors"] = sorted(detectors)
    if written_by:
        payload["generated_by"] = written_by
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
