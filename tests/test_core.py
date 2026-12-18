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


def test_fixture_list_names_unspecified_test_files_and_html_shows_classical_defects(tmp_path: Path):
    from pqcscan.report import _fixture_lines, _tally, html_report, markdown_report

    findings = [
        _finding("RSA", "src/pay/token.py", 4, "semgrep"),
        _finding("RSA", "tests/keys/rsa.pem", 1, "cdxgen"),
        _finding("Test Certificate", "tests/keys/testkey_rsa.cer", 1, "cdxgen"),
        _finding("AES-256", "src/pay/store.py", 2, "semgrep"),
        _finding("SHA-1", "src/pay/legacy.py", 3, "semgrep"),
        _finding("ML-KEM-768", "src/pay/kem.py", 5, "semgrep", hint="kem"),
    ]
    assets, _ = assemble(findings, tmp_path)
    result = ScanResult(root_name="demo", assets=assets, statuses=[])
    lines = _fixture_lines(result)
    assert any("tests/keys/rsa.pem" in line for line in lines)
    assert any("Test Certificate" in line for line in lines)
    assert all("src/pay" not in line for line in lines)
    counts = _tally(result)
    # Acceptable and PQC-ready assets stay in the omitted count. They are not fixture rows.
    assert counts["omitted"] == len(lines) + 2
    assert counts["weakened"] == 1
    page = html_report(result)
    assert "classical defects off the ticket list" in page
    assert f"<b>{counts['weakened']}</b>" in page
    assert "Test Certificate" in markdown_report(result)


def test_baselined_work_row_shows_the_reason(tmp_path: Path):
    from pqcscan.report import html_report, markdown_report

    assets, _ = assemble([_finding("RSA", "src/pay/token.py", 4, "semgrep")], tmp_path)
    assets[0].acknowledged = True
    assets[0].acknowledge_reason = "owned by payments"
    result = ScanResult(root_name="demo", assets=assets, statuses=[], baseline_present=True)
    for text in (markdown_report(result), html_report(result)):
        work = text.split("Where the work sits", 1)[1]
        assert "Already in the baseline (owned by payments)." in work


def test_sarif_tool_link_points_at_this_project(tmp_path: Path):
    from pqcscan.report import sarif_report

    assets, _ = assemble([_finding("RSA", "src/pay/token.py", 4, "semgrep")], tmp_path)
    document = json.loads(sarif_report(ScanResult(root_name="demo", assets=assets, statuses=[])))
    assert document["runs"][0]["tool"]["driver"]["informationUri"] == (
        "https://github.com/Julian-Schwabecher/quantumcrypt"
    )


def test_baseline_write_skips_test_trees(tmp_path: Path, monkeypatch):
    from pqcscan.model import DetectorStatus
    from pqcscan.scan import write_baseline

    live, _ = assemble([_finding("RSA", "src/pay/token.py", 4, "semgrep")], tmp_path)
    parked, _ = assemble([_finding("RSA", "tests/keys/rsa.pem", 1, "cdxgen")], tmp_path)
    result = ScanResult(
        root_name="demo",
        assets=live + parked,
        statuses=[DetectorStatus("semgrep", "ok", "local", 2)],
    )
    monkeypatch.setattr("pqcscan.scan.run_scan", lambda *_args, **_kwargs: result)
    output = tmp_path / "base.json"
    code, message = write_baseline(str(tmp_path), "owned by payments", output)
    assert code == 0
    assert message.startswith("Wrote 1 ")
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert [entry["location"] for entry in payload["suppressions"]] == ["src/pay/token.py"]


def test_git_url_clone_uses_the_repository_name(monkeypatch):
    import subprocess

    from pqcscan.scan import _clone_dirname, resolve_target

    assert _clone_dirname("git@github.com:acme/widget.git") == "widget"
    assert _clone_dirname("https://github.com/acme/widget.git") == "widget"
    assert _clone_dirname("ssh://git@github.com/acme/widget.git") == "widget"
    assert _clone_dirname("https://github.com/acme/widget.git/") == "widget"
    assert _clone_dirname("git@github.com:acme/odd name.git") == "odd-name"

    def fake_run(cmd, **_kwargs):
        Path(cmd[-1]).mkdir(parents=True)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("pqcscan.scan.subprocess.run", fake_run)
    root, cleanup = resolve_target("git@github.com:acme/widget.git")
    try:
        assert root.name == "widget"
        assert root.parent.name.startswith("pqcscan-clone-")
    finally:
        if cleanup is not None:
            cleanup.cleanup()


def test_scan_prints_the_output_dir_when_semgrep_is_down(tmp_path: Path, monkeypatch, capsys):
    from pqcscan.cli import main
    from pqcscan.model import DetectorStatus

    result = ScanResult(
        root_name="demo",
        assets=[],
        statuses=[DetectorStatus("semgrep", "missing", "semgrep is not installed", 0)],
        suggestions="draft\n",
        exit_code=2,
    )
    monkeypatch.setattr("pqcscan.cli.run_scan", lambda *_args, **_kwargs: result)
    out = tmp_path / "out"
    code = main(["scan", str(tmp_path), "--output-dir", str(out)])
    captured = capsys.readouterr()
    assert code == 2
    assert f"Wrote {out.resolve()}" in captured.out
    assert f"{out.as_posix()}/suggestions.md" in captured.out


def test_tls_prints_the_output_dir_only_after_it_writes(tmp_path: Path, monkeypatch, capsys):
    from pqcscan.cli import main
    from pqcscan.model import DetectorStatus

    missing = ScanResult(
        root_name="tls",
        assets=[],
        statuses=[DetectorStatus("sslyze", "missing", "not installed", 0)],
        exit_code=2,
    )
    monkeypatch.setattr("pqcscan.cli.run_tls", lambda *_args, **_kwargs: missing)
    assert main(["tls", "example.com", "--output-dir", str(tmp_path / "out")]) == 2
    assert "Wrote " not in capsys.readouterr().out

    written = ScanResult(
        root_name="tls",
        assets=[],
        statuses=[DetectorStatus("sslyze", "ok", "groups", 0)],
        exit_code=0,
    )
    monkeypatch.setattr("pqcscan.cli.run_tls", lambda *_args, **_kwargs: written)
    out = tmp_path / "tls-out"
    assert main(["tls", "example.com", "--output-dir", str(out)]) == 0
    assert f"Wrote {out.resolve()}" in capsys.readouterr().out


def test_baseline_matches_the_id_only(tmp_path: Path):
    rsa = _finding("RSA", "auth.py", 2, "semgrep")
    signature = RawFinding(
        algorithm="RS256",
        location=Location(kind="file", path="auth.py", line=9),
        source_tool="semgrep",
        primitive_hint="signature",
        snippet="RS256",
    )
    nested = _finding("RSA", "src/auth.py", 3, "semgrep")
    repay = _finding("RSA", "repay.py", 4, "semgrep")
    original, _ = assemble([rsa], tmp_path)
    entries = [
        {
            "id": original[0].bom_ref,
            "reason": "owned by payments",
            "algorithm": "RSA",
            "location": "pay.py",
        },
        {
            "id": "stale-id",
            "reason": "same file",
            "algorithm": "RSA",
            "location": "auth.py",
        },
    ]
    assets, _ = assemble([rsa, signature, nested, repay], tmp_path, entries)
    acknowledged = [asset for asset in assets if asset.acknowledged]
    assert [asset.occurrences[0].path for asset in acknowledged] == ["auth.py"]
    assert acknowledged[0].primitive == "pke"
    assert acknowledged[0].acknowledge_reason == "owned by payments"


def test_finite_field_names_and_pkcs1_padding(tmp_path: Path):
    from pqcscan.detectors.configscan import scan

    for name in ("DH-2048", "DH-1024", "dh-3072", "modp2048", "DHE-2048"):
        verdict = classify(name)
        assert verdict.canonical == "DH", name
        assert verdict.classification == "quantum-vulnerable", name
    assert classify("dh-3072").parameter_set == "3072"
    for name in ("PKCS#11", "PKCS#12", "PKCS#10"):
        assert classify(name).classification == "unspecified", name
    assert classify("PKCS1v15").canonical == "RSA"
    conf = tmp_path / "openssl.cnf"
    conf.write_text("Groups = DH-2048:ffdhe2048:modp2048:X25519\n", encoding="utf-8")
    findings, _status = scan(tmp_path)
    assert {item.algorithm for item in findings} == {"DH-2048", "ffdhe2048", "modp2048", "X25519"}


def test_size_in_the_algorithm_name_is_visible_on_the_ticket(tmp_path: Path):
    from pqcscan.report import terminal_report

    findings = [
        RawFinding(
            algorithm="RSA-2048",
            location=Location(kind="file", path="src/pay/token.py", line=4),
            source_tool="semgrep",
        ),
        RawFinding(
            algorithm="ffdhe2048",
            location=Location(kind="file", path="src/edge.conf", line=2),
            source_tool="config",
            context="tls-ingress",
        ),
    ]
    assets, _ = assemble(findings, tmp_path)
    assert all(asset.key_size is None for asset in assets)
    text = terminal_report(ScanResult(root_name="demo", assets=assets, statuses=[]))
    assert "Parameter set RSA-2048" in text
    assert "Parameter set DH-2048" in text
    assert "Parameter set not visible" not in text


def test_package_url_uses_the_last_segment():
    document = {
        "components": [
            {"type": "library", "name": "crypto", "purl": "pkg:golang/crypto/rsa@v0.31.0"},
            {"type": "library", "name": "ecdsa", "purl": "pkg:maven/org.example/ecdsa@1.0"},
            {"type": "library", "name": "rsa", "purl": "pkg:pypi/rsa@4.9"},
        ]
    }
    findings = findings_from_bom(document, "cdxgen")
    assets, _ = assemble(findings, Path("."))
    found = {(asset.canonical, asset.location_label) for asset in assets}
    assert ("RSA", "pkg:golang/crypto/rsa") in found
    assert ("ECDSA", "pkg:maven/org.example/ecdsa") in found
    assert ("RSA", "pkg:pypi/rsa") in found


def test_curve_names_keep_k1_brainpool_and_jose_sizes():
    assert classify("secp256k1").curve == "secp256k1"
    assert classify("brainpoolP256r1").curve == "brainpoolP256r1"
    assert classify("P-256").curve == "secp256r1"
    assert classify("ES256").curve == "secp256r1"
    assert classify("ES384").curve == "secp384r1"
    assert classify("ES512").curve == "secp521r1"
    text_assets, _ = assemble(
        [
            RawFinding(
                algorithm="ES256",
                location=Location(kind="file", path="src/pay/token.py", line=4),
                source_tool="semgrep",
                primitive_hint="signature",
            )
        ],
        Path("."),
    )
    from pqcscan.report import terminal_report

    text = terminal_report(ScanResult(root_name="demo", assets=text_assets, statuses=[]))
    assert "secp256r1" in text
    assert "Parameter set not visible" not in text


def test_tls_error_exits_2_and_new_findings_fail_without_a_baseline(tmp_path: Path, monkeypatch):
    from pqcscan.model import DetectorStatus
    from pqcscan.scan import run_tls

    monkeypatch.setattr(
        "pqcscan.scan.scan_tls",
        lambda _targets: ([], DetectorStatus("sslyze", "error", "edge.example:443 unreachable")),
    )
    failed = run_tls(["edge.example"], tmp_path / "err")
    assert failed.exit_code == 2

    finding = RawFinding(
        algorithm="X25519",
        location=Location(kind="host", host="edge.example:443", symbol="group"),
        source_tool="sslyze",
        context="tls-ingress",
    )
    monkeypatch.setattr(
        "pqcscan.scan.scan_tls",
        lambda _targets: ([finding], DetectorStatus("sslyze", "ok", "groups", 1)),
    )
    present = run_tls(["edge.example"], tmp_path / "new", fail_on="new-quantum-vulnerable")
    assert present.baseline_present is False
    assert present.exit_code == 1

    monkeypatch.setattr(
        "pqcscan.scan.scan_tls",
        lambda _targets: ([], DetectorStatus("sslyze", "ok", "groups", 0)),
    )
    clear = run_tls(["edge.example"], tmp_path / "clear", fail_on="new-quantum-vulnerable")
    assert clear.exit_code == 0


def test_kyber_group_line_is_left_alone(tmp_path: Path):
    conf = tmp_path / "openssl.cnf"
    conf.write_text("Groups = X25519Kyber768:X25519\n", encoding="utf-8")
    assert build_suggestions(tmp_path, []) == ""
    nginx = tmp_path / "nginx.conf"
    nginx.write_text("ssl_ecdh_curve X25519Kyber768;\n", encoding="utf-8")
    assert "X25519MLKEM768" not in build_suggestions(tmp_path, [])


def _finding(algorithm: str, path: str, line: int, source: str, hint: str = "") -> RawFinding:
    return RawFinding(
        algorithm=algorithm,
        location=Location(kind="file", path=path, line=line),
        source_tool=source,
        confidence="high",
        primitive_hint=hint,
        snippet=algorithm,
    )
