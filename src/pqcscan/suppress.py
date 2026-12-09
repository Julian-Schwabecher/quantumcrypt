"""Inline ignore comments and the baseline file.

An inline ignore drops a finding. A baseline entry keeps the finding visible and
removes it from the "new" set that fails CI. Both require a reason.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from pqcscan.model import Location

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


def load_baseline(path: Path | None) -> tuple[bool, list[dict[str, str]], list[str]]:
    """Return (file exists, valid entries, warnings)."""
    if path is None or not path.exists():
        return False, [], []
    warnings: list[str] = []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Baseline {path} is not valid JSON: {exc}") from exc
    entries = payload.get("suppressions", [])
    if not isinstance(entries, list):
        raise ValueError(f"Baseline {path} field 'suppressions' must be a list.")
    valid: list[dict[str, str]] = []
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            warnings.append(f"Baseline entry {index} is not an object; ignored.")
            continue
        reason = str(entry.get("reason", "")).strip()
        identifier = str(entry.get("id", "")).strip()
        if not reason or not identifier:
            warnings.append(f"Baseline entry {index} needs both id and reason; it does not acknowledge anything.")
            continue
        valid.append(
            {
                "id": identifier,
                "reason": reason,
                "algorithm": str(entry.get("algorithm", "")).strip(),
                "location": str(entry.get("location", "")).strip(),
            }
        )
    return True, valid, warnings


def acknowledgement(entries: list[dict[str, str]], bom_ref: str, canonical: str, location_label: str) -> str:
    for entry in entries:
        if entry["id"] == bom_ref:
            return entry["reason"]
        if entry["algorithm"] and entry["algorithm"] != canonical:
            continue
        if entry["location"] and entry["location"] in location_label and entry["id"] == bom_ref:
            return entry["reason"]
    for entry in entries:
        if entry["algorithm"] == canonical and entry["location"] and entry["location"] in location_label:
            return entry["reason"]
    return ""


def dump_baseline(entries: list[dict[str, str]]) -> str:
    entries = sorted(entries, key=lambda item: (item["id"], item["location"]))
    payload = {"version": 1, "suppressions": entries}
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
