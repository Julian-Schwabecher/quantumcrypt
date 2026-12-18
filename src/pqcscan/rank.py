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
    "ssh": 10,
    "": 0,
}
_EXPOSURE = {"host": 15, "package": 6, "file": 5}

# Directory names that hold services rather than being one. The component is
# the directory under them: services/payments/src/x.py belongs to "payments".
_CONTAINERS = {
    "app",
    "apps",
    "cmd",
    "components",
    "crates",
    "internal",
    "lib",
    "libs",
    "modules",
    "packages",
    "pkg",
    "projects",
    "services",
    "source",
    "src",
}
_BUILD_ROOTS = {"main", "test"}
_BUILD_LANGUAGES = {"java", "kotlin", "scala", "groovy", "resources", "webapp", "python", "go", "csharp"}

# Whole words only. "tls_server.py", "jwtUtils.ts", and "SignPKCS1v15" are split
# into words first, so a match never depends on which separator a team uses.
_HINTS = (
    ("tls-ingress", {"tls", "ssl", "https", "nginx", "haproxy"}),
    ("auth-signing", {"jwt", "jws", "oauth", "oidc", "saml", "signing", "signature", "sign", "token", "verify"}),
    ("long-lived", {"backup", "backups", "archive", "retention", "pii"}),
    ("data-at-rest", {"encrypt", "decrypt", "keystore", "storage", "vault", "wrap", "unwrap"}),
)
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# Library names that end in SSL are one word. "OpenSSL::PKey::DH" is not a TLS listener.
_SSL_LIBRARY = re.compile(r"(?i)\b(open|libre|boring|wolf|pyopen|j)ssl")

_KEY_FILE_ACTION = (
    "This is key material. Find the service that loads it; the migration item is that service's algorithm, "
    "and the key is replaced when the protocol it serves has a post-quantum option."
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
     "This scan cannot see what the RSA key is used for. Key transport moves to ML-KEM (FIPS 203). Signatures move to ML-DSA (FIPS 204)."),
    (("weakened", "hash", ""),
     "Replace this hash with SHA-256 or SHA-384. This is a classical defect and does not fail the post-quantum gate."),
    (("weakened", "mac", ""),
     "Move this MAC to HMAC-SHA-256. This is a classical defect and does not fail the post-quantum gate."),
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


def words(text: str) -> set[str]:
    """Lower-case words, split on punctuation, underscores, and camelCase."""
    found: set[str] = set()
    text = _SSL_LIBRARY.sub(lambda match: match.group(0).lower(), text)
    for piece in re.split(r"[^A-Za-z0-9]+", text):
        if not piece:
            continue
        found.add(piece.lower())
        found.update(part.lower() for part in _WORD.findall(piece))
    return found


def infer_context(location: Location, snippet: str, explicit: str) -> str:
    if explicit:
        return explicit
    # Location.symbol is this scanner's own label, such as "certificate-signature". It is not evidence.
    haystack = " ".join(part for part in (location.path, location.package, location.host, snippet) if part)
    seen = words(haystack)
    for name, vocabulary in _HINTS:
        if seen & vocabulary:
            return name
    return ""


def component_of(location: Location, root_name: str) -> str:
    """The directory an engineer would route a ticket to. Never a guessed team name."""
    if location.kind == "host" and location.host:
        # A listener is a host and a port. Two ports on one host are two pieces of work.
        return location.host
    if location.kind == "package" and location.package:
        return location.package.rsplit("/", 1)[-1]
    parts = [part for part in location.path.replace("\\", "/").split("/") if part and part != "."]
    directories = [part for part in parts[:-1] if not part.startswith(".")]
    if "src" in directories:
        index = directories.index("src")
        before = [part for part in directories[:index] if part.lower() not in _CONTAINERS]
        if before:
            return before[-1]
        after = directories[index + 1 :]
        if len(after) >= 2 and after[0] in _BUILD_ROOTS and after[1] in _BUILD_LANGUAGES:
            # src/main/java/com/acme/...: the module is the directory that holds src.
            return root_name or "root"
    for part in directories:
        if part.lower() not in _CONTAINERS:
            return part
    return root_name or "root"


def exposure_points(location: Location) -> int:
    points = _EXPOSURE.get(location.kind, 0)
    if words(f"{location.path} {location.host}") & {"public", "ingress", "gateway", "edge", "internet"}:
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
    if path.endswith((".conf", ".cnf", ".cfg")):
        return "S"
    if classification == "quantum-vulnerable" and (location.kind == "host" or location.symbol.startswith("certificate")):
        return "L"
    return base_effort


def recommended_action(asset: Asset) -> str:
    if asset.classification == "quantum-vulnerable" and asset.location_kind == "package":
        if asset.location_label.startswith("pkg:"):
            return "This is a dependency name. Confirm the service calls it before opening a migration ticket."
        return "This algorithm name has no source line. Confirm where it is used before scheduling a change."
    if asset.classification == "quantum-vulnerable" and asset.material:
        return _KEY_FILE_ACTION
    if asset.classification == "quantum-vulnerable" and asset.asset_type == "certificate":
        return _lookup(asset.classification, "signature", "tls-ingress")
    return _lookup(asset.classification, asset.primitive, asset.context)


def _lookup(classification: str, primitive: str, context: str) -> str:
    for key in ((classification, primitive, context), (classification, primitive, ""), (classification, "", "")):
        for candidate, sentence in _ACTIONS:
            if candidate == key:
                return sentence
    return "Review this use before the 2030 deprecation window in NIST IR 8547."


def apply_rank(asset: Asset) -> None:
    asset.risk_score, asset.risk_band = score(asset.classification, asset.context, _location_view(asset))


def _location_view(asset: Asset) -> Location:
    return Location(
        kind=asset.location_kind,
        path=asset.location_label,
        host=asset.location_label if asset.location_kind == "host" else "",
        package=asset.location_label if asset.location_kind == "package" else "",
    )
