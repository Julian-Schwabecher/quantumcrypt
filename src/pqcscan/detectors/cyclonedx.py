"""Read cryptographic assets out of a CycloneDX document."""

from __future__ import annotations

from pqcscan.classify import classify
from pqcscan.model import Location, RawFinding

# Names that are the algorithm, not a general-purpose library.
_PACKAGE_ALGORITHMS = {
    "rsa": ("RSA", "pke"),
    "ecdsa": ("ECDSA", "signature"),
}

_OID_NAMES = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.14": "SHA224withRSA",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.1": "SHA224withECDSA",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.3.101.111": "X448",
    "1.3.101.113": "Ed448",
    "1.2.840.10045.2.1": "ECDH",
    "1.3.101.112": "Ed25519",
    "1.3.101.110": "X25519",
    "1.2.840.10046.2.1": "DH",
    "1.2.840.10040.4.1": "DSA",
    "1.3.14.3.2.26": "SHA-1",
    "1.2.840.113549.2.5": "MD5",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.1.2": "AES-128",
    "2.16.840.1.101.3.4.1.6": "AES-128-GCM",
    "2.16.840.1.101.3.4.1.46": "AES-256-GCM",
    "1.2.840.113549.3.7": "3DES",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}


_EC_PUBLIC_KEY = "1.2.840.10045.2.1"


def algorithm_for_oid(oid: str) -> str:
    return _OID_NAMES.get(oid.strip(), "")


def findings_from_bom(document: dict, source: str) -> list[RawFinding]:
    components: list[dict] = []
    _walk(document.get("components") or [], components)
    findings: list[RawFinding] = []
    for component in components:
        crypto = component.get("cryptoProperties") or {}
        ctype = str(component.get("type") or "")
        if crypto or ctype in {"cryptographic-asset", "crypto-asset"}:
            findings.extend(_from_crypto_component(component, crypto, source))
            continue
        package_hit = _from_package(component, source)
        if package_hit is not None:
            findings.append(package_hit)
    return findings


def _walk(components: list, found: list[dict]) -> None:
    for component in components:
        if isinstance(component, dict):
            found.append(component)
            nested = component.get("components") or []
            if isinstance(nested, list):
                _walk(nested, found)


def _from_crypto_component(component: dict, crypto: dict, source: str) -> list[RawFinding]:
    algorithm_props = crypto.get("algorithmProperties") or {}
    name = str(component.get("name") or "").strip()
    oid = str(crypto.get("oid") or "")
    if oid in _OID_NAMES:
        mapped = _OID_NAMES[oid]
        generic = name.lower() in {"", "rsa", "ecdsa", "dsa", "dh", "ec", "ecc", "ecdh"}
        if oid == _EC_PUBLIC_KEY and name.lower() in {"ecdsa", "ecdh"}:
            # id-ecPublicKey says "an EC key". A name that says which use is more specific.
            generic = False
        if generic or name.lower().startswith("oid") or _looks_like_oid(name):
            name = mapped
    if not name and oid in _OID_NAMES:
        name = _OID_NAMES[oid]
    if not name:
        name = "unknown"
    parameter = str(algorithm_props.get("parameterSetIdentifier") or "")
    key_size = int(parameter) if parameter.isdigit() else None
    hint = str(algorithm_props.get("primitive") or "")
    curve = str(algorithm_props.get("curve") or "")
    mode = str(algorithm_props.get("mode") or "")
    asset_type = str(crypto.get("assetType") or "algorithm")
    if asset_type not in {"algorithm", "certificate", "protocol", "related-crypto-material"}:
        asset_type = "algorithm"
    if asset_type == "certificate" and classify(name).rule_id == "unspecified":
        # "pay.example" or "Test Certificate". The key and signature algorithms are listed beside it.
        return []
    occurrences = (component.get("evidence") or {}).get("occurrences") or []
    findings: list[RawFinding] = []
    if not occurrences:
        findings.append(
            _make(
                name,
                Location(kind="package", package=_stable_package(component, name, oid)),
                source,
                "medium",
                hint,
                key_size,
                "",
                curve,
                mode,
                asset_type,
            )
        )
        return findings
    for occurrence in occurrences:
        if not isinstance(occurrence, dict):
            continue
        raw_location = str(occurrence.get("location") or "")
        line = occurrence.get("line")
        line_no = int(line) if isinstance(line, int) else None
        if raw_location.startswith("pkg:"):
            location = Location(kind="package", package=raw_location, line=line_no)
        else:
            location = Location(kind="file", path=raw_location, line=line_no)
        findings.append(
            _make(name, location, source, "medium", hint, key_size, "", curve, mode, asset_type)
        )
    return findings


def _from_package(component: dict, source: str) -> RawFinding | None:
    purl = str(component.get("purl") or "")
    name = str(component.get("name") or "").lower()
    if purl.startswith("pkg:"):
        # pkg:golang/crypto/rsa@v0.31.0 → rsa
        tail = purl.rsplit("/", 1)[-1]
        name = tail.split("@", 1)[0].split("?", 1)[0].lower() or name
    mapped = _PACKAGE_ALGORITHMS.get(name)
    if not mapped:
        return None
    algorithm, hint = mapped
    return _make(
        algorithm,
        Location(kind="package", package=purl or name),
        source,
        "low",
        hint,
        None,
        "",
        "",
        "",
        "algorithm",
    )


def _make(
    algorithm: str,
    location: Location,
    source: str,
    confidence: str,
    hint: str,
    key_size: int | None,
    snippet: str,
    curve: str,
    mode: str,
    asset_type: str,
) -> RawFinding:
    return RawFinding(
        algorithm=algorithm,
        location=location,
        source_tool=source,
        confidence=confidence,
        primitive_hint=hint,
        key_size=key_size,
        snippet=snippet,
        curve=curve,
        mode=mode,
        asset_type=asset_type,
    )


def _stable_package(component: dict, name: str, oid: str) -> str:
    purl = str(component.get("purl") or "")
    if purl:
        return purl
    ref = str(component.get("bom-ref") or "")
    if ref and not _looks_like_uuid(ref):
        return ref
    return f"{name}|{oid}" if oid else name


def _looks_like_uuid(value: str) -> bool:
    token = value.removeprefix("urn:uuid:")
    pieces = token.split("-")
    return len(pieces) == 5 and all(piece.isalnum() for piece in pieces)


def _looks_like_oid(name: str) -> bool:
    parts = name.split(".")
    return len(parts) > 2 and all(part.isdigit() for part in parts if part)
