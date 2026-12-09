"""Small parsers for TLS configuration that name key-agreement groups.

nginx `ssl_ecdh_curve` and OpenSSL `Groups` are read locally. This is not a
substitute for a TLS scan of a live listener.
"""

from __future__ import annotations

import re
from pathlib import Path

from pqcscan.classify import classify
from pqcscan.model import DetectorStatus, Location, RawFinding
from pqcscan.walk import iter_files

_CURVE = re.compile(r"(?im)^\s*(ssl_ecdh_curve|ssl_curves|Groups)\s*[= ]\s*([^;#\n]+)")
_PROTOCOLS = re.compile(r"(?im)^\s*ssl_protocols\s+([^;]+);")
_LEGACY = {
    "sslv3": "SSL 3.0",
    "tlsv1": "TLS 1.0",
    "tlsv1.0": "TLS 1.0",
    "tlsv1.1": "TLS 1.1",
}
_SKIP_TOKENS = {"auto", "default", "none", "null"}


def scan(root: Path) -> tuple[list[RawFinding], DetectorStatus]:
    findings: list[RawFinding] = []
    files = iter_files(root, (".conf", ".cnf"), limit=200)
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        relative = _relative(root, path)
        for index, line in enumerate(text.splitlines(), start=1):
            findings.extend(_curves(relative, index, line))
            findings.extend(_legacy_protocols(relative, index, line))
    return findings, DetectorStatus(
        "config",
        "ok",
        "nginx ssl_ecdh_curve and OpenSSL Groups, local files only",
        len(findings),
    )


def _curves(path: str, line: int, text: str) -> list[RawFinding]:
    match = _CURVE.search(text)
    if not match:
        return []
    findings = []
    for token in _split(match.group(2)):
        verdict = classify(token)
        if verdict.classification == "unspecified":
            continue
        findings.append(
            RawFinding(
                algorithm=token,
                location=Location(kind="file", path=path, line=line),
                source_tool="config",
                confidence="high",
                snippet=text.strip()[:300],
                context="tls-ingress",
                curve=verdict.curve,
            )
        )
    return findings


def _legacy_protocols(path: str, line: int, text: str) -> list[RawFinding]:
    match = _PROTOCOLS.search(text)
    if not match:
        return []
    findings = []
    for token in _split(match.group(1)):
        mapped = _LEGACY.get(token.lower())
        if not mapped:
            continue
        findings.append(
            RawFinding(
                algorithm=mapped,
                location=Location(kind="file", path=path, line=line, symbol="protocol"),
                source_tool="config",
                confidence="high",
                snippet=text.strip()[:300],
                context="tls-ingress",
                asset_type="protocol",
            )
        )
    return findings


def _split(value: str) -> list[str]:
    parts = re.split(r"[:\s,]+", value.strip().strip(";"))
    return [part for part in parts if part and part.lower() not in _SKIP_TOKENS]


def _relative(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()
