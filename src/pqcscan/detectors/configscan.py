"""TLS configuration that names key-agreement groups or legacy protocol versions.

Local files only. This is not a substitute for a TLS scan of a live listener:
a config line says what the server was asked to offer, and `pqcscan tls` says
what it does offer.
"""

from __future__ import annotations

from pathlib import Path

from pqcscan.classify import classify
from pqcscan.model import DetectorStatus, RawFinding, Location
from pqcscan.tlsconfig import Directive, directives, legacy_protocols, names_post_quantum_group
from pqcscan.walk import Tree, collect

_DETAIL = "OpenSSL, nginx, Apache, and HAProxy group and protocol lines, local files only"


def scan(root: Path, tree: Tree | None = None) -> tuple[list[RawFinding], DetectorStatus]:
    if tree is None:
        tree = collect(root)
    findings: list[RawFinding] = []
    for directive in directives(tree):
        if directive.kind == "groups":
            findings.extend(_groups(directive))
        else:
            findings.extend(_protocols(directive))
    detail = f"{_DETAIL}; {len(tree.configs)} file(s) read"
    return findings, DetectorStatus("config", "ok", detail, len(findings))


def _groups(directive: Directive) -> list[RawFinding]:
    findings = []
    for token in directive.values:
        verdict = classify(token)
        if verdict.classification == "unspecified":
            continue
        findings.append(
            RawFinding(
                algorithm=token,
                location=Location(kind="file", path=directive.path, line=directive.line),
                source_tool="config",
                confidence="high",
                snippet=directive.text,
                context="tls-ingress",
                curve=verdict.curve,
                rule=f"config-{directive.syntax}",
                # The same line already offers ML-KEM, so the next step is not "add the hybrid".
                detail="hybrid-offered" if names_post_quantum_group(directive.values) else "",
            )
        )
    return findings


def _protocols(directive: Directive) -> list[RawFinding]:
    return [
        RawFinding(
            algorithm=name,
            location=Location(kind="file", path=directive.path, line=directive.line, symbol="protocol"),
            source_tool="config",
            confidence="high",
            snippet=directive.text,
            context="tls-ingress",
            asset_type="protocol",
            rule=f"config-{directive.syntax}",
        )
        for name in legacy_protocols(directive)
    ]
