"""Deterministic fix drafts.

Every draft is labeled "suggested, verify before merging". Nothing here edits
the tree, and nothing here is produced by a model.

The only code block is an OpenSSL `Groups` line in the syntax the file already
uses. That line is an SSL_CONF command OpenSSL 3.5 documents. Directives whose
behavior with a hybrid name was not checked get a sentence and no rewrite.
"""

from __future__ import annotations

import re
from pathlib import Path

from pqcscan.model import Asset
from pqcscan.report import is_fixture
from pqcscan.tlsconfig import Directive, directives, names_post_quantum_group
from pqcscan.walk import Tree, collect

_LABEL = "suggested, verify before merging"
_HYBRID = "X25519MLKEM768"
_JWT = re.compile(r"""(?i)\balg(?:orithm)?s?["'\s:=\[(]+["']((?:RS|ES|PS)(?:256|384|512))["']""")
_CAVEATS = (
    "OpenSSL 3.5 or later, TLS 1.3 only. Keep the current group so peers without the hybrid still connect. "
    "This does not change the certificate and it is not a FIPS 140 validation. "
    "Confirm with `pqcscan tls <host> --require-hybrid` (sslyze 7 `--supported_groups`) before merging. "
    "Support for the hybrid is not completion under CCCS ITSM.40.001."
)


def build_suggestions(root: Path, assets: list[Asset], tree: Tree | None = None) -> str:
    if tree is None:
        tree = collect(root)
    blocks: list[str] = []
    blocks.extend(_config_suggestions(tree))
    blocks.extend(_jwt_suggestions(assets))
    if not blocks:
        return ""
    body = "\n\n".join(blocks)
    return (
        "# Suggestions\n\n"
        f"Each block below is {_LABEL}. None of these edits were applied.\n\n"
        f"{body}\n"
    )


def _config_suggestions(tree: Tree) -> list[str]:
    blocks = []
    for directive in directives(tree):
        if directive.kind != "groups" or names_post_quantum_group(directive.values):
            continue
        draft = _draft(directive)
        if draft:
            blocks.append(
                "\n".join([f"## {directive.path}:{directive.line}", "", _LABEL, "", _CAVEATS, "", "```", draft, "```"])
            )
        else:
            blocks.append(
                "\n".join([f"## {directive.path}:{directive.line}", "", _LABEL, "", _prose(directive)])
            )
    return blocks


def _draft(directive: Directive) -> str:
    """The same directive with the hybrid first. Empty when the directive is left alone."""
    current = ":".join(directive.values)
    if directive.syntax == "openssl":
        return f"{directive.keyword} = {_HYBRID}:{current}"
    if directive.syntax == "nginx-conf-command":
        return f"ssl_conf_command {directive.keyword} {_HYBRID}:{current};"
    if directive.syntax == "apache-conf-cmd" and directive.keyword.lower() in {"groups", "curves"}:
        return f"SSLOpenSSLConfCmd {directive.keyword} {_HYBRID}:{current}"
    return ""


def _prose(directive: Directive) -> str:
    if directive.syntax == "nginx-ecdh-curve":
        return (
            f"This nginx `{directive.keyword}` line names a classical group. "
            "Do not rewrite that directive in place. Where the TLS library is OpenSSL 3.5 or later, "
            f"prefer a `Groups` line that prepends {_HYBRID} and keeps the existing group. "
            "The certificate is unchanged. Confirm the negotiated group with a TLS scan before merging."
        )
    return (
        f"This `{directive.keyword}` line names a classical group. "
        f"This scan did not check how that directive treats a hybrid name, so no rewrite is drafted. "
        f"Where the TLS library is OpenSSL 3.5 or later, {_HYBRID} can be offered ahead of the existing group. "
        "The certificate is unchanged. Confirm the negotiated group with a TLS scan before merging."
    )


def _jwt_suggestions(assets: list[Asset]) -> list[str]:
    blocks = []
    seen: set[tuple[str, int]] = set()
    for asset in assets:
        if asset.suppressed or asset.classification != "quantum-vulnerable" or is_fixture(asset):
            continue
        if asset.context != "auth-signing" and asset.primitive != "signature":
            continue
        for occurrence in asset.occurrences:
            found = _JWT.search(occurrence.snippet) if occurrence.snippet else None
            if not found:
                continue
            marker = (occurrence.path, occurrence.line or 0)
            if marker in seen:
                continue
            seen.add(marker)
            blocks.append(
                "\n".join(
                    [
                        f"## {occurrence.path}:{occurrence.line or 1}",
                        "",
                        _LABEL,
                        "",
                        f"The literal `{found.group(1)}` is {asset.canonical}. Read the signing algorithm from configuration. "
                        "Do not replace it with a name the verifiers do not implement.",
                    ]
                )
            )
    blocks.sort()
    return blocks
