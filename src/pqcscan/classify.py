"""Deterministic algorithm classification.

The matcher is the source of truth for whether something is quantum-vulnerable.
An LLM is never consulted here. Hints from detectors are accepted only when they
agree with the family; that rejects mislabeled primitives from upstream tools.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pqcscan.model import PRIMITIVES


@dataclass(frozen=True)
class Rule:
    rule_id: str
    canonical: str
    classification: str
    primitive: str
    effort: str
    source: str
    summary: str


@dataclass(frozen=True)
class Verdict:
    rule_id: str
    canonical: str
    primitive: str
    classification: str
    oid: str | None
    effort: str
    source: str
    parameter_set: str
    curve: str
    mode: str
    classical_note: str
    observed: str


RULES: tuple[Rule, ...] = (
    Rule(
        "hybrid-pqc",
        "hybrid",
        "pqc-ready",
        "combiner",
        "S",
        "NIST IR 8547 (October 2026), composite key establishment: approved when at least one input is an approved post-quantum scheme. Hybrids observed here are X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024.",
        "A hybrid that combines a classical agreement with ML-KEM (or ML-DSA) is PQC-ready.",
    ),
    Rule(
        "ml-kem",
        "ML-KEM",
        "pqc-ready",
        "kem",
        "M",
        "FIPS 203. Kyber is accepted as the pre-standard name and recorded as ML-KEM.",
        "ML-KEM, including the Kyber name still seen in code.",
    ),
    Rule(
        "ml-dsa",
        "ML-DSA",
        "pqc-ready",
        "signature",
        "M",
        "FIPS 204. Dilithium is accepted as the pre-standard name and recorded as ML-DSA.",
        "ML-DSA, including the Dilithium name still seen in code.",
    ),
    Rule(
        "slh-dsa",
        "SLH-DSA",
        "pqc-ready",
        "signature",
        "L",
        "FIPS 205. SPHINCS+ is accepted as the pre-standard name and recorded as SLH-DSA.",
        "SLH-DSA, including the SPHINCS+ name. Effort is L because signatures are large and verification stacks differ.",
    ),
    Rule(
        "x25519",
        "X25519",
        "quantum-vulnerable",
        "key-agree",
        "L",
        "NIST IR 8547 Table 4: elliptic-curve Diffie-Hellman at every approved strength is deprecated after 2030 and disallowed after 2035. X25519 is ECDH on Curve25519.",
        "X25519 and X448 key agreement.",
    ),
    Rule(
        "eddsa",
        "EdDSA",
        "quantum-vulnerable",
        "signature",
        "M",
        "NIST IR 8547 Table 2: EdDSA (FIPS 186-5, RFC 8032), including Ed25519 and Ed448, is deprecated after 2030 and disallowed after 2035 at every approved strength.",
        "EdDSA, Ed25519, and Ed448.",
    ),
    Rule(
        "ecdsa",
        "ECDSA",
        "quantum-vulnerable",
        "signature",
        "M",
        "NIST IR 8547 Table 2: ECDSA (FIPS 186-5) is deprecated after 2030 and disallowed after 2035 at every approved strength, including P-256, P-384, and P-521.",
        "ECDSA, including JWT ES256, ES384, and ES512.",
    ),
    Rule(
        "ecdh",
        "ECDH",
        "quantum-vulnerable",
        "key-agree",
        "L",
        "NIST IR 8547 Table 4: elliptic-curve Diffie-Hellman and MQV (SP 800-56A) are deprecated after 2030 and disallowed after 2035 at every approved strength.",
        "ECDH, ECMQV, and named curves used as key-agreement groups (secp256r1, P-256, P-384, P-521, prime256v1).",
    ),
    Rule(
        "rsa",
        "RSA",
        "quantum-vulnerable",
        "pke",
        "M",
        "NIST IR 8547 Tables 2 and 4: RSA signatures (FIPS 186-5) and RSA key establishment (SP 800-56B) are deprecated after 2030 and disallowed after 2035 at every strength of at least 112 bits. JWT RS* and PS* are RSA signatures.",
        "RSA encryption, RSA signatures, and RSA-PSS. Size does not change the class.",
    ),
    Rule(
        "dh",
        "DH",
        "quantum-vulnerable",
        "key-agree",
        "L",
        "NIST IR 8547 Table 4: finite-field Diffie-Hellman (SP 800-56A) is deprecated after 2030 and disallowed after 2035 at every approved strength.",
        "Finite-field Diffie-Hellman, including DHE group names.",
    ),
    Rule(
        "dsa",
        "DSA",
        "quantum-vulnerable",
        "signature",
        "M",
        "NIST IR 8547 Table 2: DSA (FIPS 186-5) is deprecated after 2030 and disallowed after 2035 at every approved strength.",
        "DSA signatures. Checked after ECDSA and ML-DSA so those names are not swallowed.",
    ),
    Rule(
        "triple-des",
        "3DES",
        "weakened",
        "block-cipher",
        "S",
        "NIST SP 800-131A disallows 3-key TDEA and DES. This is a classical defect, tracked separately from the IR 8547 public-key transition.",
        "DES, 3DES, and DESede.",
    ),
    Rule(
        "rc4",
        "RC4",
        "weakened",
        "stream-cipher",
        "S",
        "NIST SP 800-131A disallows RC4. Classical defect, not an IR 8547 public-key finding.",
        "RC4 and RC2.",
    ),
    Rule(
        "md5",
        "MD5",
        "weakened",
        "hash",
        "S",
        "NIST SP 800-131A disallows MD5 for digital signatures and hash-only applications. Classical defect.",
        "MD5.",
    ),
    Rule(
        "sha-1",
        "SHA-1",
        "weakened",
        "hash",
        "S",
        "NIST SP 800-131A disallows SHA-1 for digital signature generation. Classical defect. HMAC-SHA-1 is recorded as a MAC and still weakened.",
        "SHA-1, including HMAC-SHA-1.",
    ),
    Rule(
        "aes-128",
        "AES-128",
        "acceptable",
        "block-cipher",
        "S",
        "NIST IR 8547 Table 1 keeps AES-128 in Category 1 and does not put it on the public-key deprecation schedule. Counted as omitted noise, not as a ticket.",
        "AES-128, including AES-128-GCM. AES with no visible size stays unspecified.",
    ),
    Rule(
        "aes-256",
        "AES-256",
        "acceptable",
        "block-cipher",
        "S",
        "AES-192 and AES-256 remain acceptable symmetric ciphers. IR 8547 does not deprecate them.",
        "AES-192 and AES-256.",
    ),
    Rule(
        "aes-unspecified",
        "AES",
        "unspecified",
        "block-cipher",
        "S",
        "AES with no key length in the finding. Not counted as quantum-vulnerable and not failed in CI.",
        "AES whose size was not visible to the detector.",
    ),
    Rule(
        "sha-2",
        "SHA-2",
        "acceptable",
        "hash",
        "S",
        "SHA-256, SHA-384, SHA-512, and SHA-3 remain acceptable. The scanner records them when a detector emits them and does not go hunting for every hash call.",
        "SHA-256 and stronger hashes, including SHA-3 and SHAKE.",
    ),
    Rule(
        "hmac-sha2",
        "HMAC-SHA-256",
        "acceptable",
        "mac",
        "S",
        "HMAC-SHA-256 and the JWT HS* algorithms are symmetric. They are not in the IR 8547 public-key disallowance.",
        "HMAC-SHA-256/384/512 and JWT HS256/HS384/HS512.",
    ),
    Rule(
        "chacha20",
        "ChaCha20",
        "acceptable",
        "stream-cipher",
        "S",
        "ChaCha20-Poly1305 is a modern symmetric construction. It is not an IR 8547 public-key finding.",
        "ChaCha20 and Salsa20.",
    ),
    Rule(
        "tls-legacy",
        "TLS",
        "weakened",
        "other",
        "S",
        "TLS 1.0, TLS 1.1, and SSL are classical protocol defects. The quantum finding for a listener is the key-exchange group and the certificate, reported as their own assets.",
        "SSL, TLS 1.0, and TLS 1.1.",
    ),
    Rule(
        "tls-modern",
        "TLS",
        "acceptable",
        "other",
        "S",
        "TLS 1.2 and TLS 1.3 are recorded as protocol assets. Hybrid key agreement still needs a PQC group inside TLS 1.3; the version alone is not PQC-ready.",
        "TLS 1.2 and TLS 1.3.",
    ),
)


_BY_ID = {rule.rule_id: rule for rule in RULES}

_JWT = {
    "rs256": "rsa",
    "rs384": "rsa",
    "rs512": "rsa",
    "ps256": "rsa",
    "ps384": "rsa",
    "ps512": "rsa",
    "es256": "ecdsa",
    "es384": "ecdsa",
    "es512": "ecdsa",
    "eddsa": "eddsa",
    "hs256": "hmac-sha2",
    "hs384": "hmac-sha2",
    "hs512": "hmac-sha2",
}

_COMPATIBLE = {
    "hybrid": {"combiner", "kem", "key-agree"},
    "ML-KEM": {"kem"},
    "ML-DSA": {"signature"},
    "SLH-DSA": {"signature"},
    "X25519": {"key-agree"},
    "EdDSA": {"signature"},
    "ECDSA": {"signature"},
    "ECDH": {"key-agree"},
    "RSA": {"pke", "signature", "key-agree"},
    "DH": {"key-agree"},
    "DSA": {"signature"},
    "3DES": {"block-cipher"},
    "RC4": {"stream-cipher"},
    "MD5": {"hash", "mac"},
    "SHA-1": {"hash", "mac"},
    "AES-128": {"block-cipher", "ae"},
    "AES-256": {"block-cipher", "ae"},
    "AES": {"block-cipher", "ae"},
    "SHA-2": {"hash", "xof"},
    "HMAC-SHA-256": {"mac"},
    "ChaCha20": {"stream-cipher", "ae"},
    "TLS": {"other"},
}

_MLKEM_OID = {
    "512": "2.16.840.1.101.3.4.4.1",
    "768": "2.16.840.1.101.3.4.4.2",
    "1024": "2.16.840.1.101.3.4.4.3",
}
_MLDSA_OID = {
    "44": "2.16.840.1.101.3.4.3.17",
    "65": "2.16.840.1.101.3.4.3.18",
    "87": "2.16.840.1.101.3.4.3.19",
}


def normalize_token(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _hybrid(token: str) -> bool:
    pq = any(part in token for part in ("mlkem", "kyber", "mldsa", "dilithium", "slhdsa", "sphincs"))
    classical = any(
        part in token
        for part in ("x25519", "x448", "secp", "ed25519", "rsa", "ecdsa", "p256", "p384", "p521", "curvesm2", "prime256")
    )
    return pq and classical


def _select_rule(token: str, key_size: int | None) -> Rule:
    if token in _JWT:
        return _BY_ID[_JWT[token]]
    if _hybrid(token):
        return _BY_ID["hybrid-pqc"]
    if "mlkem" in token or "kyber" in token:
        return _BY_ID["ml-kem"]
    if "mldsa" in token or "dilithium" in token:
        return _BY_ID["ml-dsa"]
    if "slhdsa" in token or "sphincs" in token:
        return _BY_ID["slh-dsa"]
    if "x25519" in token or "x448" in token:
        return _BY_ID["x25519"]
    if "ed25519" in token or "ed448" in token or "eddsa" in token:
        return _BY_ID["eddsa"]
    if "ecdsa" in token:
        return _BY_ID["ecdsa"]
    if "ecdh" in token or "ecmqv" in token or any(
        part in token for part in ("secp", "prime256", "p256", "p384", "p521", "brainpool")
    ):
        return _BY_ID["ecdh"]
    if token in {"ec", "ecc", "elliptic"} or "ecpublickey" in token:
        return _BY_ID["ecdh"]
    if "rsa" in token or "rsassa" in token or "pkcs1" in token:
        return _BY_ID["rsa"]
    if "diffiehellman" in token or "ffdh" in token or token in {"dh", "dhe"} or token.startswith("dhe"):
        return _BY_ID["dh"]
    if "dsa" in token:
        return _BY_ID["dsa"]
    if any(part in token for part in ("3des", "tripledes", "desede")) or token == "des":
        return _BY_ID["triple-des"]
    if "rc4" in token or "rc2" in token:
        return _BY_ID["rc4"]
    if "md5" in token:
        return _BY_ID["md5"]
    if "sha1" in token:
        return _BY_ID["sha-1"]
    if "chacha" in token or "salsa20" in token:
        return _BY_ID["chacha20"]
    if token in {"hs256", "hs384", "hs512"} or (
        "hmac" in token and any(part in token for part in ("sha256", "sha384", "sha512"))
    ):
        return _BY_ID["hmac-sha2"]
    aes_bits = _aes_bits(token, key_size)
    if "aes" in token or aes_bits is not None and token in {"aes", "aesgcm"}:
        if aes_bits is not None and aes_bits <= 128:
            return _BY_ID["aes-128"]
        if aes_bits is not None and aes_bits >= 192:
            return _BY_ID["aes-256"]
        if "aes" in token:
            return _BY_ID["aes-unspecified"]
    if any(part in token for part in ("sha256", "sha384", "sha512", "sha3", "shake128", "shake256")):
        return _BY_ID["sha-2"]
    if token in {"tls10", "tls11", "sslv2", "sslv3", "sslv30"} or token in {"ssl30", "tls1"}:
        return _BY_ID["tls-legacy"]
    if token in {"tls12", "tls13"}:
        return _BY_ID["tls-modern"]
    raise KeyError(token)


def _aes_bits(token: str, key_size: int | None) -> int | None:
    if "aes128" in token:
        return 128
    if "aes192" in token:
        return 192
    if "aes256" in token:
        return 256
    if key_size in {128, 192, 256}:
        return key_size
    return None


def _jwt_rsa(token: str) -> bool:
    return len(token) > 2 and token[:2] in {"rs", "ps"} and token[2:].isdigit()


def _hash_and_rsa(token: str) -> bool:
    return "rsa" in token and any(part in token for part in ("sha1", "sha256", "sha384", "sha512", "md5"))


def _primitive(rule: Rule, token: str, hint: str, mode: str) -> str:
    primitive = rule.primitive
    if rule.canonical in {"AES-128", "AES-256", "AES"} and (mode == "gcm" or "gcm" in token or hint == "ae"):
        primitive = "ae"
    if rule.rule_id == "sha-1" and ("hmac" in token or hint == "mac"):
        primitive = "mac"
    forced_signature = rule.rule_id == "rsa" and (
        "withrsa" in token or _jwt_rsa(token) or _hash_and_rsa(token)
    )
    if forced_signature or (rule.rule_id == "rsa" and hint == "signature"):
        primitive = "signature"
    if not forced_signature and hint in PRIMITIVES and hint in _COMPATIBLE.get(rule.canonical, set()):
        if not (rule.canonical.startswith("AES") and primitive == "ae" and hint == "block-cipher"):
            primitive = hint
        if rule.canonical.startswith("AES") and hint == "ae":
            primitive = "ae"
    if rule.canonical == "HMAC-SHA-256":
        primitive = "mac"
    if rule.rule_id == "hybrid-pqc":
        primitive = "combiner"
    return primitive


def _parameter_and_oid(rule: Rule, token: str, key_size: int | None) -> tuple[str, str | None, int | None]:
    oid: str | None = None
    parameter = ""
    size = key_size
    if rule.rule_id == "ml-kem":
        for bits in ("1024", "768", "512"):
            if bits in token:
                parameter = f"ML-KEM-{bits}"
                oid = _MLKEM_OID[bits]
                break
        if not parameter:
            parameter = "ML-KEM"
    elif rule.rule_id == "ml-dsa":
        for level in ("87", "65", "44"):
            if level in token:
                parameter = f"ML-DSA-{level}"
                oid = _MLDSA_OID[level]
                break
        if not parameter:
            parameter = "ML-DSA"
    elif rule.rule_id == "slh-dsa":
        parameter = "SLH-DSA"
    elif rule.rule_id == "rsa":
        found = _trailing_size(token)
        if found and size is None:
            size = found
        if size:
            parameter = str(size)
        oid = "1.2.840.113549.1.1.11" if "sha256" in token else "1.2.840.113549.1.1.1"
    elif rule.rule_id == "ecdsa":
        oid = "1.2.840.10045.4.3.2"
        parameter = _curve_name(token) or (str(size) if size else "")
    elif rule.rule_id == "eddsa":
        oid = "1.3.101.112" if "ed25519" in token or token == "eddsa" else "1.3.101.113"
        parameter = "Ed25519" if oid.endswith("112") else "Ed448"
    elif rule.rule_id == "x25519":
        oid = "1.3.101.110" if "x448" not in token else "1.3.101.111"
        parameter = "X25519" if "x448" not in token else "X448"
    elif rule.rule_id == "ecdh":
        oid = "1.2.840.10045.2.1"
        parameter = _curve_name(token)
    elif rule.rule_id == "dh":
        oid = "1.2.840.10046.2.1"
        found = _trailing_size(token)
        if found and size is None:
            size = found
        parameter = str(size) if size else ""
    elif rule.rule_id == "dsa":
        oid = "1.2.840.10040.4.1"
        parameter = str(size) if size else ""
    elif rule.rule_id == "sha-1":
        oid = "1.3.14.3.2.26"
    elif rule.rule_id == "md5":
        oid = "1.2.840.113549.2.5"
    elif rule.rule_id == "sha-2":
        if "sha384" in token:
            oid = "2.16.840.1.101.3.4.2.2"
            parameter = "384"
        elif "sha512" in token:
            oid = "2.16.840.1.101.3.4.2.3"
            parameter = "512"
        else:
            oid = "2.16.840.1.101.3.4.2.1"
            parameter = "256"
    elif rule.rule_id == "aes-128":
        oid = "2.16.840.1.101.3.4.1.6" if "gcm" in token else "2.16.840.1.101.3.4.1.2"
        parameter = "128"
        size = 128
    elif rule.rule_id == "aes-256":
        bits = _aes_bits(token, key_size) or 256
        parameter = str(bits)
        size = bits
        oid = "2.16.840.1.101.3.4.1.46" if bits == 256 and "gcm" in token else None
    elif rule.rule_id == "triple-des":
        oid = "1.2.840.113549.3.7"
    elif rule.rule_id in {"tls-legacy", "tls-modern"}:
        parameter = _tls_version(token)
    if rule.rule_id == "hmac-sha2":
        if token.endswith("384"):
            parameter = "384"
        elif token.endswith("512"):
            parameter = "512"
        else:
            parameter = "256"
    return parameter, oid, size


def _trailing_size(token: str) -> int | None:
    match = re.search(r"(1024|1536|2048|3072|4096|8192)$", token)
    if match:
        return int(match.group(1))
    return None


def _curve_name(token: str) -> str:
    if "p521" in token or "secp521" in token:
        return "secp521r1"
    if "p384" in token or "secp384" in token:
        return "secp384r1"
    if "p256" in token or "secp256" in token or "prime256" in token:
        return "secp256r1"
    if "x25519" in token:
        return "X25519"
    return ""


def _tls_version(token: str) -> str:
    return {
        "tls10": "1.0",
        "tls11": "1.1",
        "tls12": "1.2",
        "tls13": "1.3",
        "sslv2": "sslv2",
        "sslv3": "sslv3",
        "sslv30": "sslv3",
        "ssl30": "sslv3",
        "tls1": "1.0",
    }.get(token, "")


def _canonical_name(rule: Rule, token: str, parameter: str) -> str:
    if rule.rule_id == "hybrid-pqc":
        return _hybrid_name(token)
    if rule.rule_id == "ml-kem":
        return parameter or "ML-KEM"
    if rule.rule_id == "ml-dsa":
        return parameter or "ML-DSA"
    if rule.rule_id == "slh-dsa":
        return "SLH-DSA"
    if rule.rule_id == "hmac-sha2":
        return f"HMAC-SHA-{parameter}" if parameter else "HMAC-SHA-256"
    if rule.rule_id in {"tls-legacy", "tls-modern"}:
        version = parameter or "unknown"
        return f"TLS {version}" if version.startswith("1.") else version.upper()
    if rule.rule_id == "aes-256" and parameter == "192":
        return "AES-192"
    return rule.canonical


def _hybrid_name(token: str) -> str:
    known = (
        ("x25519mlkem768", "X25519MLKEM768"),
        ("secp256r1mlkem768", "SecP256r1MLKEM768"),
        ("p256mlkem768", "SecP256r1MLKEM768"),
        ("secp384r1mlkem1024", "SecP384r1MLKEM1024"),
        ("p384mlkem1024", "SecP384r1MLKEM1024"),
        ("curvesm2mlkem768", "curveSM2MLKEM768"),
    )
    for needle, name in known:
        if needle in token:
            return name
    return "hybrid"


def _curve(rule: Rule, token: str, explicit: str, parameter: str) -> str:
    if explicit:
        return explicit
    if rule.rule_id in {"ecdsa", "ecdh", "x25519", "eddsa"}:
        named = _curve_name(token) or parameter
        if named in {"Ed25519", "Ed448", "X25519", "X448", "secp256r1", "secp384r1", "secp521r1"}:
            return named
        return _curve_name(token)
    return ""


def _mode(token: str, explicit: str) -> str:
    if explicit in {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}:
        return explicit
    for name in ("gcm", "ccm", "cbc", "ecb", "cfb", "ofb", "ctr"):
        if name in token:
            return name
    return ""


def _classical_note(rule: Rule, key_size: int | None) -> str:
    if rule.rule_id == "rsa" and key_size is not None and key_size < 2048:
        return f"RSA-{key_size} is also below the classical 2048-bit floor."
    if rule.rule_id == "dh" and key_size is not None and key_size < 2048:
        return f"DH-{key_size} is also below the classical 2048-bit floor."
    return ""


def classify(
    algorithm: str,
    *,
    primitive_hint: str = "",
    key_size: int | None = None,
    curve: str = "",
    mode: str = "",
) -> Verdict:
    observed = algorithm.strip() or "unknown"
    token = normalize_token(observed)
    try:
        rule = _select_rule(token, key_size)
    except KeyError:
        hint = primitive_hint if primitive_hint in PRIMITIVES else "unknown"
        return Verdict(
            rule_id="unspecified",
            canonical=observed,
            primitive=hint,
            classification="unspecified",
            oid=None,
            effort="M",
            source="No classification rule matched this algorithm name.",
            parameter_set="",
            curve=curve,
            mode=_mode(token, mode),
            classical_note="",
            observed=observed,
        )
    parameter, oid, size = _parameter_and_oid(rule, token, key_size)
    chosen_mode = _mode(token, mode)
    primitive = _primitive(rule, token, primitive_hint, chosen_mode)
    canonical = _canonical_name(rule, token, parameter)
    return Verdict(
        rule_id=rule.rule_id,
        canonical=canonical,
        primitive=primitive,
        classification=rule.classification,
        oid=oid,
        effort=rule.effort,
        source=rule.source,
        parameter_set=parameter,
        curve=_curve(rule, token, curve, parameter),
        mode=chosen_mode,
        classical_note=_classical_note(rule, size),
        observed=observed,
    )


def rules_for_docs() -> tuple[Rule, ...]:
    return RULES
