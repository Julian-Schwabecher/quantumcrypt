"""Map a TLS observation to findings. The sslyze driver fills the observation."""

from __future__ import annotations

from dataclasses import dataclass, field

from pqcscan.model import Location, RawFinding


@dataclass
class CertificateFact:
    subject: str = ""
    key_type: str = ""
    key_size: int | None = None
    signature_algorithm: str = ""
    not_valid_before: str = ""
    not_valid_after: str = ""
    curve: str = ""


@dataclass
class TlsObservation:
    host: str
    port: int
    accepted_versions: list[str] = field(default_factory=list)
    post_quantum_groups: list[str] = field(default_factory=list)
    elliptic_groups: list[str] = field(default_factory=list)
    finite_field_groups: list[str] = field(default_factory=list)
    certificates: list[CertificateFact] = field(default_factory=list)


def findings_from_observation(observation: TlsObservation) -> list[RawFinding]:
    host = f"{observation.host}:{observation.port}"
    findings: list[RawFinding] = []
    for version in observation.accepted_versions:
        findings.append(
            _host_finding(
                host,
                version,
                symbol=f"version:{version}",
                asset_type="protocol",
                snippet=f"accepted {version}",
            )
        )
    for name in observation.post_quantum_groups:
        findings.append(_host_finding(host, _group_name(name), symbol=f"group:{name}", snippet=f"group {name}"))
    for name in observation.elliptic_groups:
        findings.append(_host_finding(host, _group_name(name), symbol=f"group:{name}", snippet=f"group {name}"))
    for name in observation.finite_field_groups:
        findings.append(_host_finding(host, _group_name(name), symbol=f"group:{name}", snippet=f"group {name}"))
    for certificate in observation.certificates:
        key_algorithm = _cert_key_algorithm(certificate.key_type)
        if key_algorithm:
            findings.append(
                _host_finding(
                    host,
                    key_algorithm,
                    symbol="certificate-key",
                    asset_type="certificate",
                    key_size=certificate.key_size,
                    curve=certificate.curve,
                    primitive_hint="signature",
                    subject=certificate.subject,
                    not_before=certificate.not_valid_before,
                    not_after=certificate.not_valid_after,
                    snippet=certificate.subject[:200],
                )
            )
        if certificate.signature_algorithm:
            findings.append(
                _host_finding(
                    host,
                    certificate.signature_algorithm,
                    symbol="certificate-signature",
                    asset_type="certificate",
                    primitive_hint="signature",
                    subject=certificate.subject,
                    not_before=certificate.not_valid_before,
                    not_after=certificate.not_valid_after,
                    snippet=certificate.signature_algorithm,
                )
            )
    return findings


def _host_finding(
    host: str,
    algorithm: str,
    *,
    symbol: str,
    asset_type: str = "algorithm",
    snippet: str = "",
    key_size: int | None = None,
    primitive_hint: str = "",
    subject: str = "",
    not_before: str = "",
    not_after: str = "",
    curve: str = "",
) -> RawFinding:
    return RawFinding(
        algorithm=algorithm,
        location=Location(kind="host", host=host, symbol=symbol),
        source_tool="sslyze",
        confidence="high",
        primitive_hint=primitive_hint,
        key_size=key_size,
        snippet=snippet,
        context="tls-ingress",
        asset_type=asset_type,
        curve=curve,
        subject=subject,
        not_valid_before=not_before,
        not_valid_after=not_after,
    )


def _group_name(value: str) -> str:
    text = value.strip()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text


def _cert_key_algorithm(key_type: str) -> str:
    token = key_type.lower()
    if "rsa" in token:
        return "RSA"
    if "ed25519" in token:
        return "Ed25519"
    if "ed448" in token:
        return "Ed448"
    if "x25519" in token:
        return "X25519"
    if token in {"ec", "ecdsa"} or "elliptic" in token or token.endswith("ec"):
        return "ECDSA"
    return key_type
