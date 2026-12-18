"""Read the TLS lines that name key-agreement groups or protocol versions.

One parser serves the config detector and the suggestion drafts, so a line is
never reported by one and missed by the other. Supported: OpenSSL `Groups` and
`Curves`, nginx `ssl_ecdh_curve`, `ssl_conf_command Groups`, and
`ssl_protocols`, Apache `SSLOpenSSLConfCmd` and `SSLProtocol`, and HAProxy
`ssl-default-bind-curves`, `curves`, and `ssl-min-ver`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pqcscan.walk import Tree

_FLAGS = re.IGNORECASE


@dataclass(frozen=True)
class Directive:
    path: str
    line: int
    text: str
    kind: str  # "groups" or "protocols"
    syntax: str
    keyword: str
    values: tuple[str, ...]


# syntax name, kind, pattern. The keyword is group 1 and the value is the last group.
_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("openssl", "groups", re.compile(r"^\s*(Groups|Curves)\s*=\s*([^#\n]+)", _FLAGS)),
    ("nginx-conf-command", "groups", re.compile(r"^\s*ssl_conf_command\s+(Groups|Curves)\s+([^;#\n]+)", _FLAGS)),
    ("nginx-ecdh-curve", "groups", re.compile(r"^\s*(ssl_ecdh_curve|ssl_curves)\s+([^;#\n]+)", _FLAGS)),
    (
        "apache-conf-cmd",
        "groups",
        re.compile(r"^\s*SSLOpenSSLConfCmd\s+(Groups|Curves|ECDHParameters)\s+([^#\n]+)", _FLAGS),
    ),
    ("haproxy", "groups", re.compile(r"^\s*(ssl-default-(?:bind|server)-curves)\s+([^#\n]+)", _FLAGS)),
    ("haproxy", "groups", re.compile(r"^\s*(?:bind|server)\s.*\b(curves)\s+(\S+)", _FLAGS)),
    ("nginx-protocols", "protocols", re.compile(r"^\s*(ssl_protocols)\s+([^;#\n]+)", _FLAGS)),
    ("apache-protocol", "protocols", re.compile(r"^\s*(SSLProtocol)\s+([^#\n]+)", _FLAGS)),
    ("haproxy-min-ver", "protocols", re.compile(r"^\s*[^#\n]*\b(ssl-min-ver)\s+(\S+)", _FLAGS)),
)
_SKIP_VALUES = {"auto", "default", "none", "null", "all"}


def directives(tree: Tree) -> list[Directive]:
    found: list[Directive] = []
    for path in tree.configs:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found.extend(parse(tree.relative(path), text))
    return found


def parse(path: str, text: str) -> list[Directive]:
    found: list[Directive] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith(("#", ";", "//")):
            continue
        for syntax, kind, pattern in _PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            values = _values(match.group(match.lastindex or 2), kind)
            if values:
                found.append(
                    Directive(
                        path=path,
                        line=number,
                        text=line.strip()[:300],
                        kind=kind,
                        syntax=syntax,
                        keyword=match.group(1),
                        values=values,
                    )
                )
            break
    return found


def names_post_quantum_group(values: tuple[str, ...]) -> bool:
    folded = "".join(values).lower().replace("-", "").replace("_", "")
    return "mlkem" in folded or "kyber" in folded


def legacy_protocols(directive: Directive) -> list[str]:
    """SSL 3.0, TLS 1.0, and TLS 1.1 that the line turns on. A leading minus turns one off."""
    names = {
        "sslv2": "SSL 2.0",
        "sslv3": "SSL 3.0",
        "tlsv1": "TLS 1.0",
        "tlsv1.0": "TLS 1.0",
        "tlsv1.1": "TLS 1.1",
    }
    found = []
    for value in directive.values:
        if value.startswith("-"):
            continue
        mapped = names.get(value.lstrip("+").lower())
        if mapped and mapped not in found:
            found.append(mapped)
    return found


def _values(raw: str, kind: str) -> tuple[str, ...]:
    separators = r"[\s,]+" if kind == "protocols" else r"[:\s,]+"
    parts = re.split(separators, raw.strip().strip(";").strip())
    cleaned = []
    for part in parts:
        token = part.strip("\"'").lstrip("?*")
        if not token or token.lower() in _SKIP_VALUES:
            continue
        cleaned.append(token)
    return tuple(cleaned)
