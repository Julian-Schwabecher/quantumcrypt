"""Keys and certificates on disk: PEM, DER, and OpenSSH files.

No library is used and nothing leaves the machine. A small DER reader pulls out
what an inventory row needs: the algorithm, the modulus size or curve, the
certificate signature algorithm, the subject, and the validity dates. Private
key bytes are parsed for their size and are never copied into a finding.

An encrypted PKCS#8 key hides its algorithm, so it is counted and not guessed.
"""

from __future__ import annotations

import base64
import binascii
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from pqcscan.model import DetectorStatus, Location, RawFinding
from pqcscan.walk import Tree, collect

_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 .]+?)-----(.*?)-----END \1-----", re.S)
_SSH_LINE = re.compile(
    r"^(?:\S+\s+)?(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-[a-z0-9]+|sk-[a-z0-9@.\-]+)\s+([A-Za-z0-9+/=]{40,})",
    re.M,
)

_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH",
    "1.2.840.10046.2.1": "DH",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.14": "SHA224withRSA",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.1": "SHA224withECDSA",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.2.840.10040.4.3": "SHA1withDSA",
    "2.16.840.1.101.3.4.3.2": "SHA256withDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
# SLH-DSA parameter sets occupy 2.16.840.1.101.3.4.3.20 through .31.
_SLH_DSA_ARC = "2.16.840.1.101.3.4.3."
_CURVE_OIDS = {
    "1.2.840.10045.3.1.1": "secp192r1",
    "1.2.840.10045.3.1.7": "secp256r1",
    "1.3.132.0.33": "secp224r1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}
_NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}
_SSH_CURVES = {"nistp256": "secp256r1", "nistp384": "secp384r1", "nistp521": "secp521r1"}


@dataclass
class _Key:
    algorithm: str = ""
    size: int | None = None
    curve: str = ""


def scan(root: Path, tree: Tree | None = None) -> tuple[list[RawFinding], DetectorStatus]:
    if tree is None:
        tree = collect(root)
    findings: list[RawFinding] = []
    hidden = 0
    for path in tree.key_files:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        found, encrypted = _read_file(tree.relative(path), data)
        findings.extend(found)
        hidden += encrypted
    detail = f"PEM, DER, and OpenSSH key and certificate files, local files only; {len(tree.key_files)} file(s) read"
    if hidden:
        detail += f"; {hidden} encrypted key(s) whose algorithm is not visible"
    return findings, DetectorStatus("keys", "ok", detail, len(findings))


def _read_file(path: str, data: bytes) -> tuple[list[RawFinding], int]:
    findings: list[RawFinding] = []
    encrypted = 0
    text = data.decode("utf-8", errors="replace")
    blocks = list(_BLOCK.finditer(text))
    for block in blocks:
        label = block.group(1).strip()
        line = text.count("\n", 0, block.start()) + 1
        if label == "ENCRYPTED PRIVATE KEY":
            encrypted += 1
            continue
        findings.extend(_from_block(path, line, label, _decode(block.group(2))))
    if blocks:
        return findings, encrypted
    for match in _SSH_LINE.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        key = _ssh_public(match.group(1), _b64(match.group(2)))
        if key.algorithm:
            findings.append(_key_finding(path, line, key, "public-key", f"OpenSSH public key ({match.group(1)})", "ssh"))
    if findings or not data.startswith(b"\x30"):
        return findings, encrypted
    # Binary DER: a certificate, a public key, or an unencrypted PKCS#8 key.
    for label in ("CERTIFICATE", "PUBLIC KEY", "PRIVATE KEY"):
        found = _from_block(path, 1, label, data)
        if found:
            return found, encrypted
    return findings, encrypted


def _from_block(path: str, line: int, label: str, der: bytes) -> list[RawFinding]:
    try:
        if label in {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"}:
            return _certificate(path, line, der)
        if label in {"CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}:
            key = _spki(der, *_child(der, *_child(der, *_top(der), 0), 2))
            return [_key_finding(path, line, key, "public-key", "certificate request", "")] if key.algorithm else []
        if label == "OPENSSH PRIVATE KEY":
            key = _ssh_private(der)
            return [_key_finding(path, line, key, "private-key", "OpenSSH private key", "ssh")] if key.algorithm else []
        key, material = _named_key(label, der)
    except (ValueError, IndexError, struct.error):
        key, material = _label_only(label)
    if not key.algorithm:
        return []
    return [_key_finding(path, line, key, material, label.lower(), "")]


def _named_key(label: str, der: bytes) -> tuple[_Key, str]:
    if label == "RSA PRIVATE KEY":
        return _Key("RSA", _rsa_private_size(der)), "private-key"
    if label == "RSA PUBLIC KEY":
        start, end = _top(der)
        return _Key("RSA", _bits(der, *_child(der, start, end, 0))), "public-key"
    if label == "EC PRIVATE KEY":
        return _Key("EC", curve=_sec1_curve(der)), "private-key"
    if label == "EC PARAMETERS":
        tag, start, end = _tlv(der, 0)
        return _Key("EC", curve=_CURVE_OIDS.get(_oid(der[start:end]), "") if tag == 0x06 else ""), "public-key"
    if label == "DSA PRIVATE KEY":
        start, end = _top(der)
        return _Key("DSA", _bits(der, *_child(der, start, end, 1))), "private-key"
    if label == "DSA PARAMETERS":
        start, end = _top(der)
        return _Key("DSA", _bits(der, *_child(der, start, end, 0))), "public-key"
    if label in {"DH PARAMETERS", "X9.42 DH PARAMETERS"}:
        start, end = _top(der)
        return _Key("DH", _bits(der, *_child(der, start, end, 0))), "public-key"
    if label == "PRIVATE KEY":
        return _pkcs8(der), "private-key"
    if label == "PUBLIC KEY":
        return _spki(der, *_top(der)), "public-key"
    return _Key(), ""


def _label_only(label: str) -> tuple[_Key, str]:
    """A legacy encrypted key still names its algorithm in the PEM label."""
    for prefix, algorithm in (("RSA ", "RSA"), ("EC ", "EC"), ("DSA ", "DSA"), ("DH ", "DH")):
        if label.startswith(prefix):
            return _Key(algorithm), "private-key" if "PRIVATE" in label else "public-key"
    return _Key(), ""


def _certificate(path: str, line: int, der: bytes) -> list[RawFinding]:
    start, end = _top(der)
    tbs = _child(der, start, end, 0)
    fields = _children(der, *tbs)
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]
    # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    signature_oid = _oid(der[slice(*_child(der, *_child(der, start, end, 1), 0))])
    validity = _children(der, fields[3][1], fields[3][2])
    not_before = _time(der, validity[0])
    not_after = _time(der, validity[1])
    subject = _name(der, fields[4][1], fields[4][2])
    key = _spki(der, fields[5][1], fields[5][2])
    findings: list[RawFinding] = []
    if key.algorithm:
        algorithm = "ECDSA" if key.algorithm == "EC" else key.algorithm
        findings.append(
            RawFinding(
                algorithm=algorithm,
                location=Location(kind="file", path=path, line=line, symbol="certificate-key"),
                source_tool="keys",
                confidence="high",
                primitive_hint="signature",
                key_size=key.size,
                snippet=f"certificate {subject}".strip()[:200],
                asset_type="certificate",
                curve=key.curve,
                subject=subject,
                not_valid_before=not_before,
                not_valid_after=not_after,
                rule="keys-certificate",
            )
        )
    signature = _signature_name(signature_oid)
    if signature:
        findings.append(
            RawFinding(
                algorithm=signature,
                location=Location(kind="file", path=path, line=line, symbol="certificate-signature"),
                source_tool="keys",
                confidence="high",
                primitive_hint="signature",
                snippet=f"certificate signed with {signature}",
                asset_type="certificate",
                subject=subject,
                not_valid_before=not_before,
                not_valid_after=not_after,
                rule="keys-certificate",
            )
        )
    return findings


def _key_finding(path: str, line: int, key: _Key, material: str, what: str, context: str) -> RawFinding:
    return RawFinding(
        algorithm=key.algorithm,
        location=Location(kind="file", path=path, line=line, symbol=material),
        source_tool="keys",
        confidence="high",
        key_size=key.size,
        snippet=what,
        context=context,
        asset_type="related-crypto-material",
        curve=key.curve,
        material=material,
        rule="keys-" + material,
    )


def _signature_name(oid: str) -> str:
    if oid in _SIGNATURE_OIDS:
        return _SIGNATURE_OIDS[oid]
    if oid.startswith(_SLH_DSA_ARC) and oid.rsplit(".", 1)[-1].isdigit() and 20 <= int(oid.rsplit(".", 1)[-1]) <= 31:
        return "SLH-DSA"
    return ""


# --- key structures -------------------------------------------------------------


def _spki(der: bytes, start: int, end: int) -> _Key:
    """SubjectPublicKeyInfo: AlgorithmIdentifier, then the key as a BIT STRING."""
    algorithm = _children(der, *_child(der, start, end, 0))
    oid = _oid(der[algorithm[0][1] : algorithm[0][2]])
    name = _KEY_OIDS.get(oid, "")
    if not name and oid.startswith(_SLH_DSA_ARC):
        name = _signature_name(oid)
    key = _Key(name)
    if name in {"RSA", "RSASSA-PSS"}:
        bits = _child(der, start, end, 1)
        inner = der[bits[0] + 1 : bits[1]]  # skip the unused-bits byte
        key.size = _bits(inner, *_child(inner, *_top(inner), 0))
    elif name == "EC" and len(algorithm) > 1 and algorithm[1][0] == 0x06:
        key.curve = _CURVE_OIDS.get(_oid(der[algorithm[1][1] : algorithm[1][2]]), "")
    elif name in {"DSA", "DH"} and len(algorithm) > 1 and algorithm[1][0] == 0x30:
        key.size = _bits(der, *_child(der, algorithm[1][1], algorithm[1][2], 0))
    return key


def _pkcs8(der: bytes) -> _Key:
    """PrivateKeyInfo: version, AlgorithmIdentifier, then the key in an OCTET STRING."""
    start, end = _top(der)
    algorithm = _children(der, *_child(der, start, end, 1))
    name = _KEY_OIDS.get(_oid(der[algorithm[0][1] : algorithm[0][2]]), "")
    key = _Key(name)
    if name in {"RSA", "RSASSA-PSS"}:
        inner = der[slice(*_child(der, start, end, 2))]
        key.size = _rsa_private_size(inner)
    elif name == "EC" and len(algorithm) > 1 and algorithm[1][0] == 0x06:
        key.curve = _CURVE_OIDS.get(_oid(der[algorithm[1][1] : algorithm[1][2]]), "")
    elif name in {"DSA", "DH"} and len(algorithm) > 1 and algorithm[1][0] == 0x30:
        key.size = _bits(der, *_child(der, algorithm[1][1], algorithm[1][2], 0))
    return key


def _rsa_private_size(der: bytes) -> int:
    start, end = _top(der)
    return _bits(der, *_child(der, start, end, 1))


def _sec1_curve(der: bytes) -> str:
    start, end = _top(der)
    for tag, child_start, child_end in _children(der, start, end):
        if tag == 0xA0:
            inner_tag, inner_start, inner_end = _tlv(der, child_start)
            if inner_tag == 0x06 and inner_end <= child_end:
                return _CURVE_OIDS.get(_oid(der[inner_start:inner_end]), "")
    return ""


def _ssh_private(data: bytes) -> _Key:
    magic = b"openssh-key-v1\x00"
    if not data.startswith(magic):
        return _Key()
    position = len(magic)
    for _ in range(3):  # cipher name, KDF name, KDF options
        _value, position = _ssh_string(data, position)
    position += 4  # number of keys
    public, _ = _ssh_string(data, position)
    key_type, _ = _ssh_string(public, 0)
    return _ssh_public(key_type.decode("ascii", errors="replace"), public)


def _ssh_public(key_type: str, blob: bytes) -> _Key:
    try:
        inner_type, position = _ssh_string(blob, 0)
    except (ValueError, struct.error):
        return _Key()
    name = inner_type.decode("ascii", errors="replace") or key_type
    if name == "ssh-rsa":
        try:
            _exponent, position = _ssh_string(blob, position)
            modulus, _ = _ssh_string(blob, position)
        except (ValueError, struct.error):
            return _Key("RSA")
        return _Key("RSA", _int_bits(modulus))
    if name == "ssh-dss":
        try:
            prime, _ = _ssh_string(blob, position)
        except (ValueError, struct.error):
            return _Key("DSA")
        return _Key("DSA", _int_bits(prime))
    if "ed25519" in name:
        return _Key("Ed25519")
    if "ed448" in name:
        return _Key("Ed448")
    if "ecdsa" in name:
        curve = next((value for key, value in _SSH_CURVES.items() if key in name), "")
        return _Key("ECDSA", curve=curve)
    return _Key()


def _ssh_string(data: bytes, position: int) -> tuple[bytes, int]:
    (length,) = struct.unpack_from(">I", data, position)
    start = position + 4
    end = start + length
    if end > len(data):
        raise ValueError("truncated OpenSSH field")
    return data[start:end], end


# --- DER ----------------------------------------------------------------------------


def _tlv(data: bytes, position: int) -> tuple[int, int, int]:
    """Tag, content start, content end. Raises ValueError on anything it cannot read."""
    if position + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[position]
    first = data[position + 1]
    start = position + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or start + count > len(data):
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[start : start + count], "big")
        start += count
    end = start + length
    if end > len(data):
        raise ValueError("DER value runs past the end")
    return tag, start, end


def _top(data: bytes) -> tuple[int, int]:
    tag, start, end = _tlv(data, 0)
    if tag != 0x30:
        raise ValueError("not a DER sequence")
    return start, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    found = []
    position = start
    while position < end and len(found) < 64:
        tag, child_start, child_end = _tlv(data, position)
        if child_end > end:
            raise ValueError("DER child runs past its parent")
        found.append((tag, child_start, child_end))
        position = child_end
    return found


def _child(data: bytes, start: int, end: int, index: int) -> tuple[int, int]:
    _tag, child_start, child_end = _children(data, start, end)[index]
    return child_start, child_end


def _bits(data: bytes, start: int, end: int) -> int:
    return _int_bits(data[start:end])


def _int_bits(value: bytes) -> int:
    return int.from_bytes(value, "big").bit_length()


def _oid(value: bytes) -> str:
    if not value:
        return ""
    numbers = [value[0] // 40 if value[0] < 80 else 2, value[0] % 40 if value[0] < 80 else value[0] - 80]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            numbers.append(current)
            current = 0
    return ".".join(str(number) for number in numbers)


def _time(data: bytes, field: tuple[int, int, int]) -> str:
    tag, start, end = field
    text = data[start:end].decode("ascii", errors="replace")
    if tag == 0x17 and len(text) >= 12:  # UTCTime, two-digit year
        year = int(text[:2])
        text = ("19" if year >= 50 else "20") + text
    if len(text) < 14 or not text[:14].isdigit():
        return ""
    return f"{text[0:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}+00:00"


def _name(data: bytes, start: int, end: int) -> str:
    parts = []
    for _set_tag, set_start, set_end in _children(data, start, end):
        for _seq_tag, seq_start, seq_end in _children(data, set_start, set_end):
            pair = _children(data, seq_start, seq_end)
            if len(pair) < 2:
                continue
            label = _NAME_OIDS.get(_oid(data[pair[0][1] : pair[0][2]]))
            if not label:
                continue
            raw = data[pair[1][1] : pair[1][2]]
            value = raw.decode("utf-16-be" if pair[1][0] == 0x1E else "utf-8", errors="replace")
            parts.append(f"{label}={value}")
    return ",".join(reversed(parts))


def _decode(body: str) -> bytes:
    """Base64 of a PEM body. RFC 1421 header lines, such as Proc-Type, are dropped."""
    lines = [line.strip() for line in body.strip().splitlines()]
    kept = [line for line in lines if line and ":" not in line]
    return _b64("".join(kept))


def _b64(text: str) -> bytes:
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=False)
    except (binascii.Error, ValueError):
        return b""
