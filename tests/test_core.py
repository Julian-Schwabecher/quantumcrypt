"""Core behavior that does not need a detector binary."""

from __future__ import annotations

import json
from pathlib import Path

from pqcscan.assemble import assemble, stable_id
from pqcscan.cbom import dumps_bom
from pqcscan.classify import classify, rules_for_docs
from pqcscan.detectors.cyclonedx import findings_from_bom
from pqcscan.detectors.tlsmap import CertificateFact, TlsObservation, findings_from_observation
from pqcscan.explain import explain_assets
from pqcscan.extensions import EXTENSIONS
from pqcscan.model import Location, RawFinding, ScanResult
from pqcscan.scan import _exit_code
from pqcscan.suggest import build_suggestions
from pqcscan.suppress import dump_baseline, load_baseline


def test_quantum_families_ignore_size_and_bad_hints():
    rsa_small = classify("RSA", key_size=1024)
    rsa_large = classify("RSA", key_size=4096)
    assert rsa_small.classification == rsa_large.classification == "quantum-vulnerable"
    assert rsa_small.classical_note
    assert "2048" not in (rsa_large.classical_note or "ok")
    assert classify("ES256").canonical == "ECDSA"
    assert classify("RS256").primitive == "signature"
    assert classify("HS256").classification == "acceptable"
    assert classify("HS256").primitive == "mac"
    # cdxgen 13.9.0 has labeled ECDH as kdf and HS256 as signature.
    assert classify("ECDH", primitive_hint="kdf").primitive == "key-agree"
    assert classify("X25519MLKEM768").classification == "pqc-ready"
    assert classify("X25519MLKEM768").primitive == "combiner"
    assert classify("ML-KEM-768").oid == "2.16.840.1.101.3.4.4.2"
    assert classify("ML-DSA-65").classification == "pqc-ready"
    assert classify("Ed25519").canonical == "EdDSA"
    assert classify("ecPublicKey").canonical == "ECDH"
    assert classify("P-384").classification == "quantum-vulnerable"
    assert classify("AES-128").classification == "acceptable"
    assert classify("AES", key_size=256).canonical == "AES-256"
    assert classify("AES").classification == "unspecified"
    assert classify("TLS 1.0").classification == "weakened"
    assert classify("TLS 1.3").classification == "acceptable"
    assert classify("SHA256withRSA").primitive == "signature"
    assert classify("SHA256-RSA", primitive_hint="pke").primitive == "signature"


def test_rules_doc_lists_every_rule():
    text = Path("docs/rules.md").read_text(encoding="utf-8")
    for rule in rules_for_docs():
        assert rule.rule_id in text
        assert rule.canonical in text


def test_same_asset_ignores_line_number_and_input_order():
    first = _finding("RSA", "a.py", 10, "semgrep")
    second = _finding("RS256", "a.py", 40, "cdxgen", hint="signature")
    moved = _finding("RSA", "a.py", 11, "semgrep")
    left, _ = assemble([first, second], Path("."))
    right, _ = assemble([second, moved], Path("."))
    # RS256 is a signature and RSA keygen is pke, so they stay separate.
    assert {asset.primitive for asset in left} == {"pke", "signature"}
    pke = next(asset for asset in left if asset.primitive == "pke")
    pke_moved = next(asset for asset in right if asset.primitive == "pke")
    assert pke.bom_ref == pke_moved.bom_ref
    assert pke.bom_ref == stable_id("RSA", "pke", "file:a.py")


def test_cbom_bytes_are_stable_and_spec_16():
    findings = [_finding("RSA", "a.py", 3, "semgrep"), _finding("ML-KEM-768", "b.py", 4, "semgrep", hint="kem")]
    assets, _ = assemble(findings, Path("."))
    result = ScanResult(root_name="demo", assets=assets, statuses=[])
    first = dumps_bom(result)
    second = dumps_bom(result)
    assert first == second
    document = json.loads(first)
    assert document["specVersion"] == "1.6"
    assert "timestamp" not in document["metadata"]
    assert document["serialNumber"].startswith("urn:uuid:")
    names = [component["name"] for component in document["components"]]
    assert names == sorted(names, key=lambda name: next(c["bom-ref"] for c in document["components"] if c["name"] == name))
    kinds = {component["type"] for component in document["components"]}
    assert kinds == {"cryptographic-asset"}


def test_fixture_paths_stay_off_the_ticket_list(tmp_path: Path):
    from pqcscan.report import is_fixture, terminal_report
    from pqcscan.model import ScanResult

    findings = [
        _finding("RSA", "src/pay/token.py", 4, "semgrep"),
        _finding("RSA", "vectors/rsa.pem", 1, "cdxgen"),
    ]
    assets, _ = assemble(findings, tmp_path)
    live = [asset for asset in assets if not is_fixture(asset)]
    parked = [asset for asset in assets if is_fixture(asset)]
    assert len(live) == 1 and len(parked) == 1
    text = terminal_report(ScanResult(root_name="demo", assets=assets, statuses=[]))
    assert "src/pay/token.py:4" in text
    assert "vectors/rsa.pem" not in text.split("Tickets", 1)[-1].split("Detectors", 1)[0]
    assert "not a result under NIST IR 8547" in text


def test_jwt_suggestion_does_not_name_a_replacement(tmp_path: Path):
    from pqcscan.suggest import build_suggestions

    findings = [
        RawFinding(
            algorithm="RS256",
            location=Location(kind="file", path="auth.py", line=3),
            source_tool="semgrep",
            primitive_hint="signature",
            context="auth-signing",
            snippet='jwt.encode(payload, key, algorithm="RS256")',
        )
    ]
    assets, _ = assemble(findings, tmp_path)
    text = build_suggestions(tmp_path, assets)
    assert "RS256" in text
    assert "ML-DSA" not in text
    assert "Dilithium" not in text
    assert "def " not in text


def test_openssl_groups_draft_keeps_the_classical_group(tmp_path: Path):
    from pqcscan.suggest import build_suggestions

    conf = tmp_path / "openssl.cnf"
    conf.write_text("Groups = X25519:prime256v1\n", encoding="utf-8")
    text = build_suggestions(tmp_path, [])
    assert "Groups = X25519MLKEM768:X25519:prime256v1" in text
    for phrase in (
        "OpenSSL 3.5",
        "TLS 1.3",
        "Keep the current group",
        "does not change the certificate",
        "not a FIPS 140",
        "supported_groups",
    ):
        assert phrase in text


def test_hybrid_groups_line_is_left_alone(tmp_path: Path):
    from pqcscan.suggest import build_suggestions

    conf = tmp_path / "openssl.cnf"
    conf.write_text("Groups = X25519MLKEM768:X25519\n", encoding="utf-8")
    assert build_suggestions(tmp_path, []) == ""


def test_fixture_does_not_fail_the_new_findings_gate(tmp_path: Path):
    from pqcscan.scan import _exit_code

    planted, _ = assemble([_finding("RSA", "vectors/rsa.pem", 1, "cdxgen")], tmp_path)
    planted_result = ScanResult(root_name="demo", assets=planted, statuses=[], baseline_present=True)
    assert _exit_code(planted_result, "new-quantum-vulnerable") == 0
    live, _ = assemble([_finding("RSA", "src/pay/token.py", 4, "semgrep")], tmp_path)
    live_result = ScanResult(root_name="demo", assets=live, statuses=[], baseline_present=True)
    assert _exit_code(live_result, "new-quantum-vulnerable") == 1


def test_ticket_names_the_canadian_size_step_when_the_modulus_is_visible(tmp_path: Path):
    from pqcscan.report import terminal_report

    findings = [
        RawFinding(
            algorithm="RSA",
            location=Location(kind="file", path="src/pay/token.py", line=4),
            source_tool="semgrep",
            key_size=2048,
        )
    ]
    assets, _ = assemble(findings, tmp_path)
    text = terminal_report(ScanResult(root_name="demo", assets=assets, statuses=[]))
    assert "RSA-2048" in text
    assert "3072" in text
    assert "does not change with size" in text


def test_inline_ignore_requires_a_reason(tmp_path: Path):
    path = tmp_path / "a.py"
    path.write_text(
        "\n".join(
            [
                "def ignored():",
                '    # pqcscan: ignore-next-line reason="test vector"',
                "    rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                "def kept():",
                "    # pqcscan: ignore-next-line",
                "    rsa.generate_private_key(public_exponent=65537, key_size=2048)",
            ]
        ),
        encoding="utf-8",
    )
    findings = [
        _finding("RSA", "a.py", 3, "semgrep"),
        _finding("RSA", "a.py", 6, "semgrep"),
    ]
    assets, warnings = assemble(findings, tmp_path)
    active = [asset for asset in assets if not asset.suppressed]
    assert len(active) == 1
    assert active[0].occurrences[0].line == 6
    assert any(note.startswith("a.py:3") for note in active[0].suppressed_notes)
    assert any("without a reason" in warning for warning in warnings)
    assert any("a.py:3 suppressed:" in warning for warning in warnings)


def test_baseline_acknowledges_only_with_a_reason(tmp_path: Path):
    findings = [_finding("RSA", "a.py", 2, "semgrep")]
    assets, _ = assemble(findings, tmp_path)
    bom_ref = assets[0].bom_ref
    payload = dump_baseline(
        [{"id": bom_ref, "reason": "owned by payments", "algorithm": "RSA", "location": "a.py"}]
    )
    path = tmp_path / ".pqcscan-baseline.json"
    path.write_text(payload, encoding="utf-8")
    present, entries, warnings = load_baseline(path)
    assert present and not warnings
    acknowledged, _ = assemble(findings, tmp_path, entries)
    assert acknowledged[0].acknowledged
    assert acknowledged[0].acknowledge_reason == "owned by payments"
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"suppressions": [{"id": bom_ref}]}), encoding="utf-8")
    _, valid, warnings = load_baseline(broken)
    assert valid == []
    assert warnings


def test_missing_baseline_does_not_fail_new_findings():
    result = ScanResult(
        root_name="demo",
        assets=[],
        statuses=[],
        baseline_present=False,
    )
    assert _exit_code(result, "new-quantum-vulnerable") == 0


def test_tls_groups_and_certificate_are_separate():
    observation = TlsObservation(
        host="edge.example",
        port=443,
        accepted_versions=["TLS 1.2", "TLS 1.3"],
        post_quantum_groups=["X25519MLKEM768"],
        elliptic_groups=["X25519", "prime256v1"],
        finite_field_groups=["ffdhe2048"],
        certificates=[
            CertificateFact(
                subject="CN=edge.example",
                key_type="RSAPublicKey",
                key_size=2048,
                signature_algorithm="SHA256withRSA",
                not_valid_after="2030-01-01T00:00:00+00:00",
            )
        ],
    )
    findings = findings_from_observation(observation)
    assets, _ = assemble(findings, Path("."))
    classes = {(asset.canonical, asset.classification) for asset in assets}
    assert ("X25519MLKEM768", "pqc-ready") in classes
    assert ("X25519", "quantum-vulnerable") in classes
    assert ("ECDH", "quantum-vulnerable") in classes
    assert ("DH", "quantum-vulnerable") in classes
    assert ("RSA", "quantum-vulnerable") in classes
    assert ("TLS 1.3", "acceptable") in classes
    assert all(asset.context == "tls-ingress" for asset in assets)


def test_cdxgen_asset_and_rsa_package():
    document = {
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "id-ecDH",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.10045.2.1",
                    "algorithmProperties": {"primitive": "kdf"},
                },
                "evidence": {"occurrences": [{"location": "web/session.js", "line": 12}]},
            },
            {
                "type": "cryptographic-asset",
                "name": "RSA",
                "bom-ref": "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.11",
                    "algorithmProperties": {"primitive": "pke"},
                },
            },
            {"type": "library", "name": "rsa", "purl": "pkg:pypi/rsa@4.9.1"},
            {"type": "library", "name": "requests", "purl": "pkg:pypi/requests@2.32.0"},
        ]
    }
    findings = findings_from_bom(document, "cdxgen")
    assets, _ = assemble(findings, Path("."))
    ecdh = next(asset for asset in assets if asset.canonical == "ECDH")
    assert ecdh.primitive == "key-agree"
    assert ecdh.occurrences[0].path == "web/session.js"
    package = next(asset for asset in assets if asset.location_label.startswith("pkg:"))
    assert package.canonical == "RSA"
    assert package.confidence == "low"
    named = next(asset for asset in assets if asset.location_label == "SHA256-RSA")
    assert named.primitive == "signature"
    assert named.component == "unassigned"
    assert "requests" not in {asset.canonical for asset in assets}


def test_nginx_suggestion_is_labeled(tmp_path: Path):
    conf = tmp_path / "nginx.conf"
    conf.write_text("ssl_ecdh_curve X25519:prime256v1;\n", encoding="utf-8")
    text = build_suggestions(tmp_path, [])
    assert "suggested, verify before merging" in text
    assert "X25519MLKEM768" in text
    hybrid = tmp_path / "ready.conf"
    hybrid.write_text("ssl_ecdh_curve X25519MLKEM768;\n", encoding="utf-8")
    assert build_suggestions(tmp_path, []) != ""  # the first file still suggests
    only = tmp_path / "solo"
    only.mkdir()
    (only / "nginx.conf").write_text("ssl_ecdh_curve X25519MLKEM768;\n", encoding="utf-8")
    assert build_suggestions(only, []) == ""


def test_explain_stays_offline_without_the_flag(monkeypatch):
    called = {"n": 0}

    def explode(*_args, **_kwargs):
        called["n"] += 1
        raise AssertionError("network")

    monkeypatch.setattr("urllib.request.urlopen", explode)
    monkeypatch.setenv("PQCSCAN_LLM", "1")
    monkeypatch.setenv("PQCSCAN_LLM_URL", "http://127.0.0.1:9/explain")
    assets, _ = assemble([_finding("RSA", "a.py", 1, "semgrep")], Path("."))
    assert explain_assets(assets, enabled=False) == {}
    assert called["n"] == 0


def test_extensions_are_not_implemented():
    for extension in EXTENSIONS.values():
        try:
            extension.discover(".")
        except NotImplementedError as exc:
            assert extension.name in EXTENSIONS
            assert str(exc)
        else:
            raise AssertionError(extension.name)


def _finding(algorithm: str, path: str, line: int, source: str, hint: str = "") -> RawFinding:
    return RawFinding(
        algorithm=algorithm,
        location=Location(kind="file", path=path, line=line),
        source_tool=source,
        confidence="high",
        primitive_hint=hint,
        snippet=algorithm,
    )
