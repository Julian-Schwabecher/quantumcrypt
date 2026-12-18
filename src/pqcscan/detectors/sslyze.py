"""Live TLS scan through sslyze 7.

sslyze is AGPL-3.0 and an optional extra. The default source scan does not
import it. `--elliptic_curves` was removed in 7.0; group negotiation, including
X25519MLKEM768, is `ScanCommand.SUPPORTED_GROUPS`.
"""

from __future__ import annotations

import warnings
from datetime import datetime

from pqcscan.detectors.tlsmap import CertificateFact, TlsObservation, findings_from_observation
from pqcscan.model import DetectorStatus, RawFinding


def scan(targets: list[str], timeout: int = 120) -> tuple[list[RawFinding], DetectorStatus]:
    del timeout  # sslyze manages its own per-connection timeouts
    try:
        import sslyze
        from sslyze import ScanCommand, Scanner, ServerNetworkLocation, ServerScanRequest
    except ImportError:
        return [], DetectorStatus(
            "sslyze",
            "missing",
            "sslyze is not installed. pip install 'pqcscan[tls]'. sslyze 7.0.1 is AGPL-3.0.",
        )
    unresolved = getattr(sslyze, "ServerHostnameCouldNotBeResolved", Exception)
    requests = []
    bad: list[str] = []
    for target in targets:
        try:
            host, port = split_target(target)
            requests.append(
                ServerScanRequest(
                    server_location=ServerNetworkLocation(hostname=host, port=port),
                    scan_commands={
                        ScanCommand.CERTIFICATE_INFO,
                        ScanCommand.TLS_1_0_CIPHER_SUITES,
                        ScanCommand.TLS_1_1_CIPHER_SUITES,
                        ScanCommand.TLS_1_2_CIPHER_SUITES,
                        ScanCommand.TLS_1_3_CIPHER_SUITES,
                        ScanCommand.SUPPORTED_GROUPS,
                    },
                )
            )
        except unresolved:
            bad.append(f"{target} did not resolve")
        except Exception as exc:  # malformed target or API mismatch
            bad.append(f"{target} ({exc})")
    if not requests:
        return [], DetectorStatus("sslyze", "error", "No scannable targets. " + "; ".join(bad))
    findings: list[RawFinding] = []
    with warnings.catch_warnings():
        # sslyze's bundled trust stores trip deprecation notices in `cryptography`. They are not the user's.
        warnings.simplefilter("ignore")
        scanner = Scanner()
        scanner.queue_scans(requests)
        for result in scanner.get_results():
            location = result.server_location
            host = location.hostname
            port = location.port
            scan_result = result.scan_result
            if scan_result is None:
                bad.append(f"{host}:{port} unreachable")
                continue
            observation = _observe(host, port, scan_result, sslyze)
            findings.extend(findings_from_observation(observation))
    detail = "certificate_info, TLS versions, supported_groups"
    if bad:
        detail += "; " + "; ".join(bad)
    state = "ok" if findings or not bad else "error"
    return findings, DetectorStatus("sslyze", state, detail, len(findings))


def _observe(host: str, port: int, scan_result: object, sslyze_module: object) -> TlsObservation:
    observation = TlsObservation(host=host, port=port)
    version_fields = (
        ("tls_1_0_cipher_suites", "TLS 1.0"),
        ("tls_1_1_cipher_suites", "TLS 1.1"),
        ("tls_1_2_cipher_suites", "TLS 1.2"),
        ("tls_1_3_cipher_suites", "TLS 1.3"),
    )
    for field, label in version_fields:
        attempt = getattr(scan_result, field, None)
        result = _result(attempt, sslyze_module)
        if result is not None and getattr(result, "accepted_cipher_suites", None):
            observation.accepted_versions.append(label)
    groups = _result(getattr(scan_result, "supported_groups", None), sslyze_module)
    if groups is not None:
        observation.post_quantum_groups = _names(getattr(groups, "supported_post_quantum_groups", None))
        observation.elliptic_groups = _names(getattr(groups, "supported_elliptic_curve_groups", None))
        observation.finite_field_groups = _names(getattr(groups, "supported_finite_field_dh_groups", None))
    certs = _result(getattr(scan_result, "certificate_info", None), sslyze_module)
    if certs is not None:
        for deployment in getattr(certs, "certificate_deployments", []) or []:
            chain = getattr(deployment, "received_certificate_chain", []) or []
            if not chain:
                continue
            observation.certificates.append(_certificate(chain[0]))
    return observation


def _result(attempt: object, sslyze_module: object) -> object | None:
    if attempt is None:
        return None
    status = getattr(attempt, "status", None)
    error = getattr(sslyze_module, "ScanCommandAttemptStatusEnum", None)
    if error is not None and status == getattr(error, "ERROR", None):
        return None
    return getattr(attempt, "result", None)


def _names(values: object) -> list[str]:
    if not values:
        return []
    names = []
    for value in values:
        name = getattr(value, "name", None) or str(value)
        names.append(str(name))
    return names


def _certificate(leaf: object) -> CertificateFact:
    """Read the leaf. sslyze 7 hands back a `cryptography` certificate; older builds wrap one."""
    from pqcscan.detectors.cyclonedx import algorithm_for_oid

    as_cryptography = getattr(leaf, "as_cryptography", None)
    certificate = as_cryptography() if callable(as_cryptography) else leaf
    subject = ""
    name = getattr(certificate, "subject", None)
    to_string = getattr(name, "rfc4514_string", None)
    if callable(to_string):
        subject = to_string()
    public = getattr(certificate, "public_key", None)
    if callable(public):
        public = public()
    signature_oid = getattr(certificate, "signature_algorithm_oid", None)
    dotted = str(getattr(signature_oid, "dotted_string", "") or "")
    signature = algorithm_for_oid(dotted) or str(getattr(signature_oid, "_name", "") or "") or dotted
    # The *_utc properties are timezone-aware. The older ones are naive and deprecated.
    not_before = _iso(getattr(certificate, "not_valid_before_utc", None))
    not_after = _iso(getattr(certificate, "not_valid_after_utc", None))
    key_size = getattr(public, "key_size", None)
    curve = str(getattr(getattr(public, "curve", None), "name", "") or "")
    return CertificateFact(
        subject=subject,
        key_type=type(public).__name__ if public is not None else "",
        key_size=int(key_size) if isinstance(key_size, int) else None,
        signature_algorithm=signature,
        not_valid_before=not_before,
        not_valid_after=not_after,
        curve=curve,
    )


def _iso(value: object) -> str:
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat()
    if value:
        return str(value)
    return ""


def split_target(target: str) -> tuple[str, int]:
    """host, host:port, [v6]:port, or a URL. Raises ValueError with a sentence a person can act on."""
    text = target.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if not text:
        raise ValueError(f"Not a TLS target: {target!r}. Give a host, host:port, or an https URL.")
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if not rest:
            return host, 443
        return host, _port(rest.lstrip(":"), target)
    if text.count(":") == 1:
        host, port_text = text.split(":")
        return host, _port(port_text, target)
    return text, 443


def _port(text: str, target: str) -> int:
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ValueError(f"The port in {target!r} is not a number between 1 and 65535.")
    return int(text)
