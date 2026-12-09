"""CycloneDX 1.6 CBOM writer.

The same assets always produce the same bytes: components are sorted by
bom-ref, object keys are sorted, and there is no timestamp.
"""

from __future__ import annotations

import json
import uuid

from pqcscan import __version__
from pqcscan.model import PRIMITIVES, Asset, ScanResult

_NAMESPACE = uuid.NAMESPACE_URL


def bom_serial(assets: list[Asset]) -> str:
    joined = "\n".join(sorted(asset.bom_ref for asset in assets))
    return "urn:uuid:" + str(uuid.uuid5(_NAMESPACE, "pqcscan-bom-1.6:" + joined))


def build_bom(result: ScanResult) -> dict:
    components = [_component(asset) for asset in sorted(result.assets, key=lambda asset: asset.bom_ref)]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": bom_serial(result.assets),
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "application",
                "name": result.root_name,
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "tool:pqcscan",
                        "name": "pqcscan",
                        "version": __version__,
                    }
                ]
            },
        },
        "components": components,
    }


def dumps_bom(result: ScanResult) -> str:
    return json.dumps(build_bom(result), indent=2, sort_keys=True) + "\n"


def _component(asset: Asset) -> dict:
    crypto: dict = {"assetType": asset.asset_type if asset.asset_type != "certificate" else "certificate"}
    if asset.asset_type == "protocol":
        crypto["assetType"] = "protocol"
        crypto["protocolProperties"] = {
            "type": "tls",
            "version": asset.parameter_set or "unknown",
        }
    else:
        algorithm: dict = {}
        if asset.primitive in PRIMITIVES:
            algorithm["primitive"] = asset.primitive
        if asset.parameter_set:
            algorithm["parameterSetIdentifier"] = asset.parameter_set
        if asset.curve:
            algorithm["curve"] = asset.curve
        if asset.mode in {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}:
            algorithm["mode"] = asset.mode
        if algorithm:
            crypto["algorithmProperties"] = algorithm
        if asset.oid:
            crypto["oid"] = asset.oid
        if asset.asset_type == "certificate":
            certificate: dict = {}
            if asset.subject:
                certificate["subjectName"] = asset.subject
            if asset.not_valid_before:
                certificate["notValidBefore"] = asset.not_valid_before
            if asset.not_valid_after:
                certificate["notValidAfter"] = asset.not_valid_after
            if certificate:
                crypto["certificateProperties"] = certificate
    properties = [
        {"name": "pqcscan:classification", "value": asset.classification},
        {"name": "pqcscan:confidence", "value": asset.confidence},
        {"name": "pqcscan:context", "value": asset.context or "unspecified"},
        {"name": "pqcscan:effort", "value": asset.effort},
        {"name": "pqcscan:location-kind", "value": asset.location_kind},
        {"name": "pqcscan:risk-band", "value": asset.risk_band},
        {"name": "pqcscan:risk-score", "value": str(asset.risk_score)},
        {"name": "pqcscan:rule", "value": asset.rule_id},
        {"name": "pqcscan:sources", "value": ",".join(asset.sources)},
        {"name": "pqcscan:suppressed", "value": "true" if asset.suppressed else "false"},
    ]
    if asset.acknowledged:
        properties.append({"name": "pqcscan:baseline", "value": asset.acknowledge_reason})
    if asset.classical_note:
        properties.append({"name": "pqcscan:classical-note", "value": asset.classical_note})
    if asset.suppression_reason:
        properties.append({"name": "pqcscan:suppression-reason", "value": asset.suppression_reason})
    properties.sort(key=lambda item: item["name"])
    component: dict = {
        "type": "cryptographic-asset",
        "bom-ref": asset.bom_ref,
        "name": asset.canonical,
        "cryptoProperties": crypto,
        "properties": properties,
    }
    occurrences = []
    for occurrence in asset.occurrences:
        if asset.location_kind != "file" or not occurrence.path:
            continue
        entry: dict = {"location": occurrence.path}
        if occurrence.line:
            entry["line"] = occurrence.line
        occurrences.append(entry)
    if occurrences:
        component["evidence"] = {"occurrences": occurrences}
    return component
