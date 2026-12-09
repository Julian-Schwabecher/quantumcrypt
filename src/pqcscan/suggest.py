"""Deterministic fix drafts.

Every draft is labeled "suggested, verify before merging". Nothing here edits
the tree, and nothing here is produced by a model.
"""

from __future__ import annotations

import re
from pathlib import Path

from pqcscan.model import Asset
from pqcscan.walk import iter_files

_LABEL = "suggested, verify before merging"
_GROUPS = re.compile(r"(?im)^(?P<indent>\s*)Groups\s*=\s*(?P<value>[^;#\n]+)")
_NGINX_CURVE = re.compile(r"(?im)^(?P<indent>\s*)ssl_ecdh_curve\s+(?P<value>[^;#\n]+)")
_JWT = re.compile(r"""(?i)algorithm["'\s:=]+["']((RS|ES|PS)\d{3})["']""")


def build_suggestions(root: Path, assets: list[Asset]) -> str:
    blocks: list[str] = []
    blocks.extend(_config_suggestions(root))
    blocks.extend(_jwt_suggestions(assets))
    if not blocks:
        return ""
    body = "\n\n".join(blocks)
    return (
        "# Suggestions\n\n"
        f"Each block below is {_LABEL}. None of these edits were applied.\n\n"
        f"{body}\n"
    )


def _config_suggestions(root: Path) -> list[str]:
    blocks = []
    for path in iter_files(root, (".conf", ".cnf"), limit=200):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for index, line in enumerate(text.splitlines(), start=1):
            relative = _relative(root, path)
            groups = _GROUPS.search(line)
            if groups and "mlkem" not in groups.group("value").lower().replace("-", ""):
                value = groups.group("value").strip().rstrip(";")
                blocks.append(
                    "\n".join(
                        [
                            f"## {relative}:{index}",
                            "",
                            _LABEL,
                            "",
                            "OpenSSL 3.5 or later, TLS 1.3 only. Keep the current group so peers without the hybrid still connect. "
                            "This does not change the certificate and it is not a FIPS 140 validation. "
                            "Confirm with sslyze 7 `--supported_groups` before merging. "
                            "Support for the hybrid is not completion under CCCS ITSM.40.001.",
                            "",
                            "```",
                            f"Groups = X25519MLKEM768:{value}",
                            "```",
                        ]
                    )
                )
            nginx = _NGINX_CURVE.search(line)
            if nginx and "mlkem" not in nginx.group("value").lower().replace("-", ""):
                blocks.append(
                    "\n".join(
                        [
                            f"## {relative}:{index}",
                            "",
                            _LABEL,
                            "",
                            "This nginx `ssl_ecdh_curve` line names a classical group. "
                            "Do not rewrite that directive in place. Where the TLS library is OpenSSL 3.5 or later, "
                            "prefer a `Groups` line that prepends X25519MLKEM768 and keeps the existing group. "
                            "The certificate is unchanged. Confirm the negotiated group with a TLS scan before merging.",
                        ]
                    )
                )
    return blocks


def _relative(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _jwt_suggestions(assets: list[Asset]) -> list[str]:
    blocks = []
    seen: set[tuple[str, int]] = set()
    for asset in assets:
        if asset.suppressed or asset.classification != "quantum-vulnerable":
            continue
        if asset.context != "auth-signing" and asset.primitive != "signature":
            continue
        for occurrence in asset.occurrences:
            if not occurrence.snippet or not _JWT.search(occurrence.snippet):
                continue
            marker = (occurrence.path, occurrence.line or 0)
            if marker in seen:
                continue
            seen.add(marker)
            found = _JWT.search(occurrence.snippet)
            literal = found.group(1) if found else asset.canonical
            blocks.append(
                "\n".join(
                    [
                        f"## {occurrence.path}:{occurrence.line or 1}",
                        "",
                        _LABEL,
                        "",
                        f"The literal `{literal}` is {asset.canonical}. Read the signing algorithm from configuration. "
                        "Do not replace it with a name the verifiers do not implement.",
                    ]
                )
            )
    blocks.sort()
    return blocks
