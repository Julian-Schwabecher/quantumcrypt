"""Tickets, the reports built from them, the CBOM fields, and the command line."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqcscan.assemble import assemble
from pqcscan.cbom import build_bom
from pqcscan.detectors.sslyze import split_target
from pqcscan.detectors.tlsmap import CertificateFact, TlsObservation, findings_from_observation
from pqcscan.model import Coverage, DetectorStatus, Location, RawFinding, ScanResult
from pqcscan.rank import component_of, infer_context
from pqcscan.report import (
    comment_report,
    html_report,
    is_fixture,
    listener_lines,
    markdown_report,
    past_2031,
    sarif_report,
    terminal_report,
    tickets,
    work_type,
)
from pqcscan.scan import hosts_without_hybrid, run_tls


def finding(algorithm: str, path: str, line: int, **extra) -> RawFinding:
    extra.setdefault("source_tool", "semgrep")
    return RawFinding(algorithm=algorithm, location=Location(kind="file", path=path, line=line), **extra)


def result_for(findings: list[RawFinding], **extra) -> ScanResult:
    assets, _warnings = assemble(findings, Path("."))
    return ScanResult(root_name="demo", assets=assets, statuses=[], **extra)


def test_work_type_does_not_call_every_key_agreement_tls():
    result = result_for(
        [
            finding("EC", "src/pay/keys.py", 3, primitive_hint="key-agree"),
            finding("X25519", "deploy/nginx.conf", 5, source_tool="config", context="tls-ingress"),
            finding("RSA", "src/pay/keys.py", 9),
            finding("RSA-OAEP", "src/pay/store.py", 2, context="data-at-rest"),
            finding("RS256", "src/pay/token.py", 4, primitive_hint="signature", context="auth-signing"),
            finding("ECDSA", "src/pay/ledger.py", 4, primitive_hint="signature"),
        ]
    )
    by_path = {(asset.occurrences[0].path, asset.canonical): work_type(asset) for asset in result.assets}
    assert by_path == {
        ("src/pay/keys.py", "ECDH"): "key agreement",
        ("deploy/nginx.conf", "X25519"): "TLS key agreement",
        ("src/pay/keys.py", "RSA"): "RSA key, use not visible",
        ("src/pay/store.py", "RSA"): "data at rest",
        ("src/pay/token.py", "RSA"): "token signing",
        ("src/pay/ledger.py", "ECDSA"): "signature",
    }


def test_a_signature_is_never_a_confidentiality_question():
    result = result_for(
        [
            finding("RS256", "backup/sign.py", 4, primitive_hint="signature"),
            finding("RSA", "backup/wrap.py", 4),
            finding("X25519", "edge/tls.conf", 2, source_tool="config", context="tls-ingress"),
            finding("EC", "src/keys.py", 1),
        ]
    )
    flags = {asset.occurrences[0].path: past_2031(asset) for asset in result.assets}
    assert flags == {
        "backup/sign.py": "n/a",
        "backup/wrap.py": "question",
        "edge/tls.conf": "yes",
        "src/keys.py": "unknown",
    }


def test_test_files_beside_the_code_are_fixtures():
    parked = (
        "tests/keys/rsa.pem",
        "src/pay/token_test.go",
        "src/pay/test_token.py",
        "web/src/auth.test.ts",
        "web/src/auth.spec.jsx",
        "src/test/java/com/acme/TokenTest.java",
        "Pay.Tests/TokenTests.cs",
        "spec/models/key_spec.rb",
        "web/__tests__/auth.js",
        "conftest.py",
    )
    live = ("src/pay/token.py", "src/pay/latest.go", "src/Contest.java", "docs/protest.py", "attestation/verify.py")
    assets, _warnings = assemble([finding("RSA", path, 1) for path in parked + live], Path("."))
    state = {asset.occurrences[0].path: is_fixture(asset) for asset in assets}
    assert all(state[path] for path in parked), [path for path in parked if not state[path]]
    assert not any(state[path] for path in live), [path for path in live if state[path]]


def test_ticket_carries_every_place_and_the_weakest_size():
    result = result_for(
        [
            finding("RSA", "src/pay/token.py", 40, key_size=4096),
            finding("RSA", "src/pay/token.py", 4, key_size=2048),
            finding("RSA", "src/pay/token.py", 71),
        ]
    )
    found = tickets(result)
    assert len(found) == 1
    ticket = found[0]
    assert ticket.title == "pay: RSA at src/pay/token.py:4 (+2 more) · RSA key, use not visible"
    assert ticket.places == ["src/pay/token.py:4", "src/pay/token.py:40", "src/pay/token.py:71"]
    assert "Parameter set RSA-2048." in ticket.facts
    text = terminal_report(result)
    assert "  1. pay: RSA at src/pay/token.py:4 (+2 more)" in text
    assert "     Places: src/pay/token.py:4, src/pay/token.py:40, src/pay/token.py:71" in text
    assert "     Next: " in text


def test_reports_cap_tickets_at_five_and_agree_with_each_other():
    findings = [finding("RSA", f"svc{index}/keys.py", 3) for index in range(7)]
    result = result_for(findings, coverage=Coverage(languages={"Python": 7}, uncovered={"Swift": 4}, oversized=1))
    terminal = terminal_report(result)
    comment = comment_report(result)
    markdown = markdown_report(result)
    for text in (terminal, comment, markdown):
        assert "svc4: RSA at svc4/keys.py:3" in text
        assert "svc5: RSA at svc5/keys.py:3 ·" not in text.split("Where the work sits", 1)[0]
    assert "2 more groups in report.html" in terminal
    assert "PQC Scan" in comment and "7 new quantum-vulnerable findings" in comment
    assert "No baseline file yet, so nothing fails." in comment
    assert "| 7 | 0 | 0 | 0 | 0 |" in comment
    assert "Where the work sits" not in comment
    assert "No rules for: Swift 4 file(s). A clean result says nothing about them." in terminal
    assert "1 file(s) over 1 MB were not read." in terminal
    assert "No rules for: Swift 4 file(s)" in comment
    page = html_report(result)
    assert page.count('<article class="ticket">') == 7
    assert "No rules for: Swift 4 file(s)" in page
    assert "<script" not in page


def test_comment_does_not_mention_people_or_open_tags():
    result = result_for([finding("RSA", "@acme/pay/keys.py", 3)])
    comment = comment_report(result)
    assert "@acme" not in comment
    assert "@​acme" in comment


def test_sarif_has_one_result_per_place_and_repository_paths():
    result = result_for(
        [
            finding("RSA", "src/pay/token.py", 4),
            finding("RSA", "src/pay/token.py", 71),
            finding("RSA", "tests/test_token.py", 3),
            finding("SHA-1", "src/pay/legacy.py", 2),
        ],
        sarif_prefix="services/api/",
    )
    document = json.loads(sarif_report(result))
    results = document["runs"][0]["results"]
    places = [
        (
            item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            item["locations"][0]["physicalLocation"]["region"]["startLine"],
        )
        for item in results
    ]
    assert places == [("services/api/src/pay/token.py", 4), ("services/api/src/pay/token.py", 71)]
    assert len({item["partialFingerprints"]["pqcscanAsset/v2"] for item in results}) == 2
    assert all(item["level"] == "error" for item in results)
    rule = document["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["helpUri"].endswith("/docs/rules.md")
    assert document["runs"][0]["tool"]["driver"]["version"]


def test_cbom_says_what_is_quantum_safe_in_the_standard_field():
    findings = [
        finding("RSA", "src/keys.py", 3, key_size=2048),
        finding("ML-KEM-768", "src/kem.py", 4, primitive_hint="kem"),
        finding("AES-256", "src/store.py", 5),
        finding("SHA-1", "src/legacy.py", 6),
        RawFinding(
            algorithm="RSA",
            location=Location(kind="file", path="certs/service.key", line=1, symbol="private-key"),
            source_tool="keys",
            key_size=3072,
            asset_type="related-crypto-material",
            material="private-key",
        ),
    ]
    document = build_bom(result_for(findings))
    by_place = {}
    for component in document["components"]:
        place = component["evidence"]["occurrences"][0]["location"]
        by_place[place] = component["cryptoProperties"]
    assert by_place["src/keys.py"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert by_place["src/keys.py"]["algorithmProperties"]["parameterSetIdentifier"] == "2048"
    assert by_place["src/kem.py"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert by_place["src/store.py"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 5
    assert "nistQuantumSecurityLevel" not in by_place["src/legacy.py"]["algorithmProperties"]
    key = by_place["certs/service.key"]
    assert key["assetType"] == "related-crypto-material"
    assert key["relatedCryptoMaterialProperties"] == {"size": 3072, "type": "private-key"}


def test_component_is_the_directory_a_ticket_would_be_routed_to():
    cases = {
        "src/pay/token.py": "pay",
        "services/payments/src/main/java/com/acme/Token.java": "payments",
        "src/main/java/com/acme/Token.java": "demo",
        "cmd/server/main.go": "server",
        "internal/auth/jwt.go": "auth",
        "packages/web/src/auth.ts": "web",
        "src/app.py": "demo",
        "keys.py": "demo",
        "lib/crypto.rb": "demo",
    }
    for path, expected in cases.items():
        assert component_of(Location(kind="file", path=path), "demo") == expected, path
    assert component_of(Location(kind="host", host="edge.example:443"), "demo") == "edge.example:443"


def test_context_reads_words_and_not_substrings():
    def context(path: str, snippet: str = "") -> str:
        return infer_context(Location(kind="file", path=path), snippet, "")

    assert context("src/tls_server.py") == "tls-ingress"
    assert context("src/auth/jwtUtils.ts") == "auth-signing"
    assert context("src/keys.go", "rsa.SignPKCS1v15(rand.Reader, key, 0, digest)") == "auth-signing"
    assert context("ops/backup/keys.py") == "long-lived"
    assert context("src/keys.rb", "OpenSSL::PKey::DH.new(2048)") == ""
    assert context("src/design/keys.py") == ""
    assert context("src/keys.py", "anything", ) == ""
    # A detector that names the context is believed over a guess.
    assert infer_context(Location(kind="file", path="src/tls.py"), "", "data-at-rest") == "data-at-rest"


def tls_result(groups: list[str]) -> ScanResult:
    observation = TlsObservation(
        host="edge.example",
        port=443,
        accepted_versions=["TLS 1.3"],
        post_quantum_groups=[name for name in groups if "MLKEM" in name],
        elliptic_groups=[name for name in groups if "MLKEM" not in name],
        certificates=[
            CertificateFact(
                subject="CN=edge.example",
                key_type="RSAPublicKey",
                key_size=2048,
                signature_algorithm="SHA256withRSA",
                not_valid_after="2027-01-01T00:00:00+00:00",
            )
        ],
    )
    assets, _warnings = assemble(findings_from_observation(observation), Path("."))
    return ScanResult(root_name="tls", assets=assets, statuses=[DetectorStatus("sslyze", "ok", "test", 1)], mode="tls")


def test_listener_summary_says_whether_a_hybrid_is_offered():
    ready = tls_result(["X25519MLKEM768", "X25519", "prime256v1"])
    assert listener_lines(ready) == [
        "edge.example:443 offers a post-quantum group: X25519MLKEM768. "
        "Classical groups still offered: X25519, secp256r1. Certificate key: RSA-2048."
    ]
    assert hosts_without_hybrid(ready, ["edge.example"]) == []
    text = terminal_report(ready)
    assert "A hybrid group is already offered here." in text
    assert "Prepend X25519MLKEM768" not in text
    assert "baseline write" not in text
    assert "edge.example:443: RSA · certificate" in text
    assert "Places: edge.example:443 (certificate key), edge.example:443 (certificate signature)" in text
    assert "Certificate not valid after 2027-01-01." in text
    classical = tls_result(["X25519"])
    assert listener_lines(classical)[0].startswith("edge.example:443 offered no ML-KEM group.")
    assert hosts_without_hybrid(classical, ["https://edge.example/", "other.example:8443"]) == [
        "edge.example:443",
        "other.example:8443",
    ]
    assert "Prepend X25519MLKEM768" in terminal_report(classical)


def test_require_hybrid_sets_the_exit_code(tmp_path: Path, monkeypatch):
    def fake(groups):
        observation = TlsObservation(host="edge.example", port=443, elliptic_groups=["X25519"], post_quantum_groups=groups)
        return lambda _targets: (findings_from_observation(observation), DetectorStatus("sslyze", "ok", "test", 1))

    monkeypatch.setattr("pqcscan.scan.scan_tls", fake([]))
    missing = run_tls(["edge.example"], tmp_path / "a", require_hybrid=True)
    assert missing.exit_code == 1
    assert "--require-hybrid fails this run" in terminal_report(missing)
    assert run_tls(["edge.example"], tmp_path / "b").exit_code == 0
    monkeypatch.setattr("pqcscan.scan.scan_tls", fake(["X25519MLKEM768"]))
    assert run_tls(["edge.example"], tmp_path / "c", require_hybrid=True).exit_code == 0
    assert (tmp_path / "c" / "comment.md").is_file()


def test_tls_targets_accept_hosts_ports_and_urls():
    assert split_target("edge.example") == ("edge.example", 443)
    assert split_target("edge.example:8443") == ("edge.example", 8443)
    assert split_target("https://edge.example/login") == ("edge.example", 443)
    assert split_target("https://edge.example:9443/") == ("edge.example", 9443)
    assert split_target("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert split_target("[2001:db8::1]") == ("2001:db8::1", 443)
    assert split_target("2001:db8::1") == ("2001:db8::1", 443)
    for bad in ("edge.example:https", "edge.example:0", "https://", ""):
        with pytest.raises(ValueError):
            split_target(bad)


def test_cli_defaults_to_the_current_directory(tmp_path: Path, monkeypatch, capsys):
    from pqcscan.cli import main

    seen = {}

    def fake_scan(target, output_dir, **kwargs):
        seen["scan"] = (target, kwargs["baseline"], kwargs["fail_on"])
        return ScanResult(root_name="demo", assets=[], statuses=[])

    def fake_write(target, reason, output):
        seen["write"] = (target, reason, output)
        return 0, "Wrote 0 quantum-vulnerable finding(s)"

    monkeypatch.setattr("pqcscan.cli.run_scan", fake_scan)
    monkeypatch.setattr("pqcscan.cli.write_baseline", fake_write)
    assert main(["scan", "--output-dir", str(tmp_path / "out")]) == 0
    assert seen["scan"] == (".", None, "none")
    assert main(["baseline", "write", "--reason", "owned by payments"]) == 0
    assert seen["write"] == (".", "owned by payments", None)
    capsys.readouterr()
    with pytest.raises(SystemExit) as stopped:
        main(["--help"])
    assert stopped.value.code == 0
    assert "exit codes:" in capsys.readouterr().out


def test_old_drafts_are_removed_when_there_is_nothing_to_draft(tmp_path: Path, monkeypatch):
    from pqcscan.scan import run_scan

    def detect(_root, _tree):
        return [], [DetectorStatus("semgrep", "ok", "test", 0)]

    monkeypatch.setattr("pqcscan.scan._detect", detect)
    out = tmp_path / "out"
    out.mkdir()
    (out / "suggestions.md").write_text("stale draft\n", encoding="utf-8")
    tree = tmp_path / "tree"
    tree.mkdir()
    run_scan(str(tree), out)
    assert not (out / "suggestions.md").exists()
    assert {path.name for path in out.iterdir()} == {"cbom.json", "comment.md", "report.html", "report.md", "report.sarif"}


def test_pr_comment_finds_its_comment_on_a_later_page(tmp_path: Path, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location("pr_comment", Path("scripts/pr_comment.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    calls = []

    def call(method, url, payload=None):
        calls.append((method, url))
        if url.endswith("&page=1"):
            return [{"id": number, "body": "chatter"} for number in range(100)]
        return [{"id": 777, "body": module.MARKER + "\nold report"}]

    found = module.find_comment(call, "acme/pay", "12")
    assert found["id"] == 777
    assert [url.rsplit("&", 1)[-1] for _method, url in calls] == ["page=1", "page=2"]
    assert module.find_comment(lambda *_args: [], "acme/pay", "12") is None
    long_body = module.body_for("x" * (module.LIMIT + 50))
    assert long_body.startswith(module.MARKER)
    assert "The rest is in the pqcscan-report artifact." in long_body
    report = tmp_path / "comment.md"
    monkeypatch.setenv("REPORT", str(tmp_path / "absent.md"))
    assert module.main() == 0


def test_sarif_fingerprints_survive_moved_lines_and_new_neighbours():
    def prints(lines: list[tuple[int, str]]) -> list[str]:
        findings = [finding("RSA", "src/pay/token.py", line, snippet=text) for line, text in lines]
        document = json.loads(sarif_report(result_for(findings)))
        return [item["partialFingerprints"]["pqcscanAsset/v2"] for item in document["runs"][0]["results"]]

    first = prints([(4, "rsa.generate_private_key(65537, 2048)"), (9, "padding.PKCS1v15()")])
    moved = prints([(14, "rsa.generate_private_key(65537,  2048)"), (19, "padding.PKCS1v15()")])
    assert first == moved
    grown = prints([(2, "rsa.generate_private_key(65537, 4096)"), (14, "rsa.generate_private_key(65537, 2048)"), (19, "padding.PKCS1v15()")])
    assert set(first) <= set(grown) and len(set(grown)) == 3
    twins = prints([(4, "rsa.generate_private_key(65537, 2048)"), (8, "rsa.generate_private_key(65537, 2048)")])
    assert len(set(twins)) == 2


def test_cyclonedx_keeps_a_specific_ec_name_and_drops_bare_certificate_names():
    from pqcscan.detectors.cyclonedx import findings_from_bom

    def component(name, oid="", asset_type="algorithm", primitive=""):
        crypto = {"assetType": asset_type}
        if oid:
            crypto["oid"] = oid
        if primitive:
            crypto["algorithmProperties"] = {"primitive": primitive}
        return {
            "type": "cryptographic-asset",
            "name": name,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [{"location": "certs/ec.crt"}]},
        }

    document = {
        "components": [
            component("ECDSA", "1.2.840.10045.2.1", primitive="signature"),
            component("EC", "1.2.840.10045.2.1"),
            component("RSA", "1.2.840.113549.1.1.11", primitive="pke"),
            component("pay.example", asset_type="certificate"),
            component("ML-DSA-65", "2.16.840.1.101.3.4.3.18", asset_type="certificate"),
        ]
    }
    names = [item.algorithm for item in findings_from_bom(document, "cbomkit")]
    assert names == ["ECDSA", "ECDH", "SHA256withRSA", "ML-DSA-65"]
