"""Semgrep with the rules shipped in this package.

Registry packs are not used. Metrics and the version check are off, so a scan
does not send source or rule-hit telemetry.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from pqcscan.detectors import run_command
from pqcscan.model import DetectorStatus, Location, RawFinding

_RULES = Path(__file__).resolve().parent.parent / "rules"


def scan(root: Path, timeout: int = 180) -> tuple[list[RawFinding], DetectorStatus]:
    if not _RULES.is_dir():
        return [], DetectorStatus("semgrep", "error", f"Rules directory missing: {_RULES}")
    command = _command(root)
    if command is None:
        return [], DetectorStatus(
            "semgrep",
            "missing",
            "semgrep is not installed. pip install 'pqcscan[scan]' or install semgrep 1.188 or newer on PATH.",
        )
    code, stdout, stderr = run_command(
        command,
        Path(tempfile.gettempdir()),
        timeout,
        {"SEMGREP_SEND_METRICS": "off"},
    )
    payload = _parse_json(stdout)
    if payload is None:
        detail = (stderr or stdout or "semgrep produced no JSON").strip().splitlines()
        tail = " ".join(detail[-4:])[:500]
        return [], DetectorStatus("semgrep", "error", f"exit {code}: {tail}")
    findings = [_finding(item) for item in payload.get("results") or []]
    findings = [item for item in findings if item is not None]
    errors = payload.get("errors") or []
    if not isinstance(errors, list):
        errors = [errors]
    fatal = [item for item in errors if isinstance(item, dict) and item.get("level") == "error"]
    if fatal and not findings:
        message = str(fatal[0].get("message", fatal[0]))[:400]
        return [], DetectorStatus("semgrep", "error", message)
    detail = f"local rules, metrics off, exit {code}"
    warnings = len(errors) - len(fatal)
    if warnings:
        detail += f"; {warnings} parse warning(s)"
    return findings, DetectorStatus("semgrep", "ok", detail, len(findings))


def _command(root: Path) -> list[str] | None:
    executable = _semgrep_executable()
    if executable is None:
        return None
    return [
        executable,
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--json",
        "--quiet",
        "--config",
        str(_RULES),
        "--exclude",
        ".git",
        "--exclude",
        "node_modules",
        "--exclude",
        ".venv",
        "--exclude",
        "venv",
        "--exclude",
        "pqcscan-out",
        "--timeout",
        "30",
        str(root),
    ]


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


def _finding(item: dict) -> RawFinding | None:
    extra = item.get("extra") or {}
    metadata = extra.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    algorithm = str(metadata.get("algorithm") or "").strip()
    if not algorithm:
        return None
    path = str(item.get("path") or "")
    start = item.get("start") or {}
    line = start.get("line")
    line_no = int(line) if isinstance(line, int) else None
    key_size = metadata.get("key_size")
    size = int(key_size) if isinstance(key_size, int) or (isinstance(key_size, str) and key_size.isdigit()) else None
    snippet = str(extra.get("lines") or "").strip()
    return RawFinding(
        algorithm=algorithm,
        location=Location(kind="file", path=path, line=line_no),
        source_tool="semgrep",
        confidence=str(metadata.get("confidence") or "high"),
        primitive_hint=str(metadata.get("primitive") or ""),
        key_size=size,
        snippet=snippet[:500],
        context=str(metadata.get("context") or ""),
    )
