"""Risk score, owner, and the migration sentence for one asset.

Scores are a fixed table. Nothing in this module calls a model.
"""

from __future__ import annotations

import re

from pqcscan.model import Asset, Location

_BASE = {
    "quantum-vulnerable": 50,
    "weakened": 20,
    "unspecified": 8,
    "acceptable": 0,
    "pqc-ready": 0,
}
_CONTEXT = {
    "tls-ingress": 30,
    "long-lived": 28,
    "auth-signing": 25,
    "data-at-rest": 20,
    "": 0,
}
_EXPOSURE = {"host": 15, "package": 6, "file": 5}
_SKIP = {"src", "lib", "app", "main", "source", "pkg", "internal", "benchmark", "corpus"}

_HINTS = (
    ("tls-ingress", re.compile(r"\b(tls|ssl|https|nginx)\b", re.I)),
    ("auth-signing", re.compile(r"\b(jwt|oauth|signing|signature|\bsign\b|token)\b", re.I)),
    ("long-lived", re.compile(r"\b(backup|archive|retention|pii|long[-_ ]lived)\b", re.I)),
    ("data-at-rest", re.compile(r"\b(encrypt|keystore|at[-_ ]rest|storage)\b", re.I)),
)

_ACTIONS = (
    (("quantum-vulnerable", "key-agree", "tls-ingress"),
     "Prepend X25519MLKEM768 on an OpenSSL 3.5 TLS 1.3 Groups line and keep the current group. The certificate stays as it is. Offering the hybrid is not completion under ITSM.40.001."),
    (("quantum-vulnerable", "signature", "tls-ingress"),
     "Plan the certificate migration. A hybrid key-exchange group does not replace a quantum-vulnerable certificate."),
    (("quantum-vulnerable", "pke", "tls-ingress"),
     "The certificate public key is quantum-vulnerable. Hybrid key agreement does not replace it."),
    (("quantum-vulnerable", "signature", "auth-signing"),
     "Read the signing algorithm from configuration. Do not hard-code a replacement the verifiers do not implement yet."),
    (("quantum-vulnerable", "pke", "data-at-rest"),
     "Re-wrap stored keys with ML-KEM-768 (FIPS 203). Ciphertext already stored is a harvest-now-decrypt-later exposure."),
    (("quantum-vulnerable", "key-agree", "data-at-rest"),
     "Replace this key agreement with ML-KEM (FIPS 203) or a hybrid that includes it."),
    (("quantum-vulnerable", "signature", ""),
     "Replace this signature with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."),
    (("quantum-vulnerable", "key-agree", ""),
     "Replace this key agreement with ML-KEM (FIPS 203) or a hybrid that includes it."),
    (("quantum-vulnerable", "pke", ""),
     "Replace this RSA operation with ML-KEM (FIPS 203)."),
    (("weakened", "hash", ""),
     "Replace this hash with SHA-256 or SHA-384. This is a classical defect and does not fail the post-quantum gate."),
    (("weakened", "block-cipher", ""),
     "Move this cipher to AES-256-GCM. This is a classical defect and does not fail the post-quantum gate."),
    (("weakened", "ae", ""),
     "Move this cipher to AES-256-GCM. This is a classical defect and does not fail the post-quantum gate."),
    (("weakened", "stream-cipher", ""),
     "Retire this stream cipher. This is a classical defect and does not fail the post-quantum gate."),
    (("weakened", "other", ""),
     "Retire this protocol version. The quantum question for a listener is the key-exchange group and the certificate."),
    (("pqc-ready", "", ""),
     "Keep this construction, and confirm the peer actually negotiates it."),
    (("acceptable", "", ""),
     "No post-quantum migration is indicated for this algorithm."),
    (("unspecified", "", ""),
     "The key length or parameter set was not visible. Confirm it before treating this as a migration item."),
)


def infer_context(location: Location, snippet: str, explicit: str) -> str:
    if explicit:
        return explicit
    haystack = " ".join(
        part for part in (location.path, location.symbol, location.package, location.host, snippet) if part
    )
    for name, pattern in _HINTS:
        if pattern.search(haystack):
            return name
    return ""


def component_of(location: Location, root_name: str) -> str:
    if location.kind == "host" and location.host:
        return location.host.split(":")[0]
    if location.kind == "package" and location.package:
        return location.package.rsplit("/", 1)[-1]
    parts = [part for part in location.path.replace("\\", "/").split("/") if part and part != "."]
    for part in parts[:-1]:
        if part not in _SKIP and not part.startswith("."):
            return part
    if parts:
        return parts[-1]
    return root_name or "root"


def exposure_points(location: Location) -> int:
    points = _EXPOSURE.get(location.kind, 0)
    haystack = f"{location.path} {location.host}"
    if re.search(r"\b(public|ingress|gateway|edge|internet)\b", haystack, re.I):
        points += 5
    return points


def score(classification: str, context: str, location: Location) -> tuple[int, str]:
    total = _BASE.get(classification, 0) + _CONTEXT.get(context, 0) + exposure_points(location)
    total = max(0, min(100, total))
    if total >= 90:
        band = "critical"
    elif total >= 70:
        band = "high"
    elif total >= 45:
        band = "medium"
    elif total >= 20:
        band = "low"
    else:
        band = "info"
    return total, band


def effort_for(base_effort: str, location: Location, classification: str) -> str:
    path = location.path.lower()
    if path.endswith((".conf", ".cnf")):
        return "S"
    if classification == "quantum-vulnerable" and (location.kind == "host" or location.symbol.startswith("certificate")):
        return "L"
    return base_effort


def recommended_action(asset: Asset) -> str:
    if asset.classification == "quantum-vulnerable" and asset.location_kind == "package":
        if asset.location_label.startswith("pkg:"):
            return "This is a dependency name. Confirm the service calls it before opening a migration ticket."
        return "This algorithm name has no source line. Confirm where it is used before scheduling a change."
    keys = (
        (asset.classification, asset.primitive, asset.context),
        (asset.classification, asset.primitive, ""),
        (asset.classification, "", ""),
    )
    for key in keys:
        for candidate, sentence in _ACTIONS:
            if candidate == key:
                return sentence
    return "Review this use before the 2030 deprecation window in NIST IR 8547."


def apply_rank(asset: Asset) -> None:
    asset.risk_score, asset.risk_band = score(asset.classification, asset.context, _location_view(asset))
    asset.message = _message(asset)


def _location_view(asset: Asset) -> Location:
    return Location(
        kind=asset.location_kind,
        path=asset.location_label,
        host=asset.location_label if asset.location_kind == "host" else "",
        package=asset.location_label if asset.location_kind == "package" else "",
    )


def _message(asset: Asset) -> str:
    where = asset.location_label
    if asset.occurrences:
        first = asset.occurrences[0]
        if first.line:
            where = f"{first.path}:{first.line}"
        elif first.path:
            where = first.path
    label = {
        "quantum-vulnerable": "quantum-vulnerable",
        "weakened": "classically weakened",
        "pqc-ready": "PQC-ready",
        "acceptable": "acceptable",
        "unspecified": "unspecified",
    }.get(asset.classification, asset.classification)
    note = f" {asset.classical_note}" if asset.classical_note else ""
    return f"{asset.canonical} ({asset.primitive}) is {label} at {where}.{note} {recommended_action(asset)}".strip()
