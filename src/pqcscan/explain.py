"""Optional explanations.

Off unless the process has PQCSCAN_LLM=1 and PQCSCAN_LLM_URL. The payload is the
finding metadata plus a short snippet. The reply is never used to classify.
"""

from __future__ import annotations

import json
import os
import urllib.request

from pqcscan.model import Asset

_LABEL = "suggested, verify before merging"
_MAX_FINDINGS = 20
_SNIPPET = 400


def explain_assets(assets: list[Asset], enabled: bool) -> dict[str, str]:
    if not enabled or os.environ.get("PQCSCAN_LLM") != "1":
        return {}
    url = os.environ.get("PQCSCAN_LLM_URL", "").strip()
    if not url:
        return {}
    chosen = [
        asset
        for asset in assets
        if not asset.suppressed and asset.classification in {"quantum-vulnerable", "weakened"}
    ][:_MAX_FINDINGS]
    if not chosen:
        return {}
    payload = {
        "task": "Explain these cryptography findings for a developer. Do not decide whether they are vulnerable.",
        "findings": [_minimal(asset) for asset in chosen],
    }
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        body = json.loads(response.read().decode("utf-8"))
    notes = body.get("notes", {})
    if not isinstance(notes, dict):
        return {}
    labeled: dict[str, str] = {}
    for asset in chosen:
        text = str(notes.get(asset.bom_ref, "")).strip()
        if not text:
            continue
        if _LABEL not in text.lower():
            text = f"{_LABEL}. {text}"
        labeled[asset.bom_ref] = text
    return labeled


def _minimal(asset: Asset) -> dict[str, str | int | None]:
    snippet = ""
    path = asset.location_label
    line = None
    if asset.occurrences:
        snippet = asset.occurrences[0].snippet[:_SNIPPET]
        path = asset.occurrences[0].path
        line = asset.occurrences[0].line
    return {
        "id": asset.bom_ref,
        "algorithm": asset.canonical,
        "primitive": asset.primitive,
        "classification": asset.classification,
        "path": path,
        "line": line,
        "snippet": snippet,
    }
