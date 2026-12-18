"""Semgrep with the rules shipped in this package.

Registry packs are not used. Metrics and the version check are off, so a scan
does not send source or rule-hit telemetry.

Files are passed one by one. A directory target would let Semgrep apply its
default ignore list, which drops `tests/`, `*_test.go`, `vendor/`, and `build/`
without a word, and `--disable-nosem` keeps a `# nosemgrep` comment from hiding
a line. The only way to hide a line is a pqcscan ignore with a reason.

Semgrep's JSON withholds the matched source lines and the captured
metavariables from a logged-out run. The lines are read from disk here. A rule
that needs a captured value writes it into its message as `alg=<$ALG>`,
`bits=<$BITS>`, or `curve=<$CURVE>`, which Semgrep fills in for everyone.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from pqcscan.detectors import detector_timeout, run_command
from pqcscan.model import DetectorStatus, Location, RawFinding
from pqcscan.walk import Tree, collect

_RULES = Path(__file__).resolve().parent.parent / "rules"
_BATCH_BYTES = 120_000
_BATCH_FILES = 4_000
_TAG = re.compile(r"\b(alg|bits|curve)=<([^<>]*)>")
_SNIPPET_LINES = 4
_MISSING = "semgrep is not installed. pip install 'pqcscan[scan]' or install semgrep 1.188 or newer on PATH."


def scan(root: Path, tree: Tree | None = None, timeout: int | None = None) -> tuple[list[RawFinding], DetectorStatus]:
    if not _RULES.is_dir():
        return [], DetectorStatus("semgrep", "error", f"Rules directory missing: {_RULES}")
    executable = _semgrep_executable()
    if executable is None:
        return [], DetectorStatus("semgrep", "missing", _MISSING)
    if tree is None:
        tree = collect(root)
    if not tree.sources:
        return [], DetectorStatus("semgrep", "ok", "local rules, metrics off; no file in a language with bundled rules")
    limit = timeout if timeout is not None else detector_timeout()
    findings: list[RawFinding] = []
    scanned = 0
    warnings = 0
    fatal: list[str] = []
    sources: dict[str, list[str]] = {}
    for batch in _batches([tree.relative(path) for path in tree.sources]):
        code, stdout, stderr = run_command(
            _command(executable, batch),
            tree.root,
            limit,
            {"SEMGREP_SEND_METRICS": "off"},
        )
        payload = _parse_json(stdout)
        if payload is None:
            detail = (stderr or stdout or "semgrep produced no JSON").strip().splitlines()
            tail = " ".join(detail[-4:])[:500]
            return [], DetectorStatus("semgrep", "error", f"exit {code}: {tail}")
        found = [_finding(item, tree.root, sources) for item in payload.get("results") or []]
        findings.extend(item for item in found if item is not None)
        scanned += len((payload.get("paths") or {}).get("scanned") or [])
        errors = payload.get("errors") or []
        if not isinstance(errors, list):
            errors = [errors]
        for item in errors:
            if isinstance(item, dict) and item.get("level") == "error":
                fatal.append(str(item.get("message", item))[:400])
            else:
                warnings += 1
    if fatal and not findings:
        return [], DetectorStatus("semgrep", "error", fatal[0])
    detail = f"local rules, metrics off, {scanned} file(s) read"
    if warnings:
        detail += f"; {warnings} parse warning(s)"
    if fatal:
        detail += f"; {len(fatal)} error(s), first: {fatal[0][:160]}"
    return findings, DetectorStatus("semgrep", "ok", detail, len(findings))


def _command(executable: str, files: list[str]) -> list[str]:
    return [
        executable,
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--json",
        "--quiet",
        "--config",
        str(_RULES),
        "--timeout",
        "30",
        "--",
        *files,
    ]


def _batches(names: list[str]) -> list[list[str]]:
    """Keep each command line well under the smallest ARG_MAX in use."""
    batches: list[list[str]] = []
    current: list[str] = []
    size = 0
    for name in names:
        target = "./" + name
        length = len(target.encode("utf-8", errors="surrogateescape")) + 1
        if current and (size + length > _BATCH_BYTES or len(current) >= _BATCH_FILES):
            batches.append(current)
            current = []
            size = 0
        current.append(target)
        size += length
    if current:
        batches.append(current)
    return batches


def _semgrep_executable() -> str | None:
    beside = Path(sys.executable).parent / "semgrep"
    if beside.is_file() and os.access(beside, os.X_OK):
        return str(beside)
    return shutil.which("semgrep")


def _parse_json(stdout: str) -> dict | None:
    text = stdout.strip()
    if not text:
        return None
    start = text.find("{")
    if start > 0:
        text = text[start:]
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    return payload


def _tags(message: str) -> dict[str, str]:
    """Values a rule captured and wrote into its message. An unbound `$NAME` is left out."""
    found: dict[str, str] = {}
    for name, value in _TAG.findall(message):
        value = value.strip().strip("\"'`")
        if value and not value.startswith("$"):
            found[name] = value
    return found


def _snippet(root: Path, path: str, start: int | None, end: int | None, cache: dict[str, list[str]]) -> str:
    """The matched lines, read from disk."""
    if not path or not start:
        return ""
    lines = cache.get(path)
    if lines is None:
        try:
            lines = (root / path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        cache[path] = lines
    last = min(end or start, start + _SNIPPET_LINES - 1)
    return "\n".join(line.strip() for line in lines[start - 1 : last]).strip()


def _finding(item: dict, root: Path, cache: dict[str, list[str]]) -> RawFinding | None:
    extra = item.get("extra") or {}
    metadata = extra.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    tags = _tags(str(extra.get("message") or ""))
    # A rule may let the matched literal name the algorithm, such as "PS384" or
    # "SHA256withECDSA". The table in classify.py still decides the class.
    algorithm = tags.get("alg") or str(metadata.get("algorithm") or "").strip()
    if not algorithm:
        return None
    path = str(item.get("path") or "")
    if path.startswith("./"):
        path = path[2:]
    line = (item.get("start") or {}).get("line")
    line_no = int(line) if isinstance(line, int) else None
    end = (item.get("end") or {}).get("line")
    key_size = metadata.get("key_size")
    size = int(key_size) if isinstance(key_size, int) or (isinstance(key_size, str) and key_size.isdigit()) else None
    bits = tags.get("bits", "").replace("_", "")
    if size is None and bits.isdigit() and 160 <= int(bits) <= 16384:
        size = int(bits)
    return RawFinding(
        algorithm=algorithm,
        location=Location(kind="file", path=path, line=line_no),
        source_tool="semgrep",
        confidence=str(metadata.get("confidence") or "high"),
        primitive_hint=str(metadata.get("primitive") or ""),
        key_size=size,
        snippet=_snippet(root, path, line_no, end if isinstance(end, int) else None, cache)[:500],
        context=str(metadata.get("context") or ""),
        asset_type=str(metadata.get("asset_type") or "algorithm"),
        curve=tags.get("curve", ""),
        rule=str(item.get("check_id") or "").rsplit(".", 1)[-1],
    )
