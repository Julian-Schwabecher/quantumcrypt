"""The baseline: what it records, what it acknowledges, and what still fails the gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqcscan import __version__
from pqcscan.model import DetectorStatus, Location, RawFinding
from pqcscan.scan import run_scan, write_baseline
from pqcscan.suppress import BASELINE_NAME, read_baseline


def finding(algorithm: str, path: str, line: int, tool: str = "semgrep", hint: str = "") -> RawFinding:
    return RawFinding(
        algorithm=algorithm,
        location=Location(kind="file", path=path, line=line),
        source_tool=tool,
        confidence="high",
        primitive_hint=hint,
    )


@pytest.fixture
def detectors(monkeypatch):
    """Stand in for the detector binaries. A test sets `.findings` and `.ran`."""

    class Fake:
        findings: list[RawFinding] = []
        ran: tuple[str, ...] = ("semgrep", "config", "keys")

    def detect(_root, _tree):
        names = dict.fromkeys(("semgrep", "cdxgen", "config", "keys"))
        statuses = [
            DetectorStatus(name, "ok" if name in Fake.ran else "skipped", "test", 0) for name in names
        ]
        return list(Fake.findings), statuses

    monkeypatch.setattr("pqcscan.scan._detect", detect)
    return Fake


def scan(root: Path, fail_on: str = "new-quantum-vulnerable"):
    return run_scan(str(root), root / "out", fail_on=fail_on, write=False)


def test_baseline_is_written_beside_the_tree_and_found_there(tmp_path: Path, detectors):
    detectors.findings = [finding("RSA", "src/pay/token.py", 4), finding("RSA", "src/pay/token.py", 9)]
    code, message = write_baseline(str(tmp_path), "owned by payments")
    assert code == 0 and "Wrote 1 " in message
    payload = json.loads((tmp_path / BASELINE_NAME).read_text(encoding="utf-8"))
    assert payload["version"] == 2
    assert payload["generated_by"] == f"pqcscan {__version__}"
    assert payload["detectors"] == ["config", "keys", "semgrep"]
    assert payload["suppressions"][0]["occurrences"] == 2
    assert payload["suppressions"][0]["primitive"] == "pke"
    # No --baseline and no --fail-on: the file at the scan root is still used.
    result = scan(tmp_path, fail_on="none")
    assert result.baseline_present
    assert [asset.acknowledged for asset in result.assets] == [True]
    assert scan(tmp_path).exit_code == 0


def test_a_second_use_in_a_listed_file_fails_the_gate(tmp_path: Path, detectors):
    detectors.findings = [finding("RSA", "src/pay/token.py", 4)]
    write_baseline(str(tmp_path), "owned by payments")
    # The line moved. The finding is the same one.
    detectors.findings = [finding("RSA", "src/pay/token.py", 40)]
    assert scan(tmp_path).exit_code == 0
    # A second call appeared in the file the baseline already lists.
    detectors.findings = [finding("RSA", "src/pay/token.py", 40), finding("RSA", "src/pay/token.py", 71)]
    grown = scan(tmp_path)
    assert grown.exit_code == 1
    asset = grown.assets[0]
    assert not asset.acknowledged
    assert asset.baseline_note == "The baseline names 1 place(s) for this finding in this file. This scan sees 2."
    # One of the two calls was removed again.
    detectors.findings = [finding("RSA", "src/pay/token.py", 71)]
    assert scan(tmp_path).exit_code == 0


def test_a_detector_the_baseline_never_ran_does_not_fail_the_gate(tmp_path: Path, detectors):
    detectors.findings = [finding("RSA", "src/pay/token.py", 4)]
    write_baseline(str(tmp_path), "owned by payments")
    detectors.ran = ("semgrep", "config", "keys", "cdxgen")
    detectors.findings = [
        finding("RSA", "src/pay/token.py", 4),
        finding("RSA", "web/session.js", 12, tool="cdxgen"),
    ]
    result = scan(tmp_path)
    assert result.exit_code == 0
    outside = [asset for asset in result.assets if asset.outside_baseline]
    assert [asset.occurrences[0].path for asset in outside] == ["web/session.js"]
    assert any("cdxgen ran in this scan and did not run when the baseline was written" in w for w in result.warnings)
    # A use that a detector from baseline time can see still fails.
    detectors.findings.append(finding("ECDSA", "src/pay/sign.py", 3, hint="signature"))
    assert scan(tmp_path).exit_code == 1


def test_rewriting_keeps_reasons_and_drops_what_is_gone(tmp_path: Path, detectors):
    detectors.findings = [finding("RSA", "src/pay/token.py", 4), finding("RSA", "src/old/legacy.py", 2)]
    write_baseline(str(tmp_path), "owned by payments")
    detectors.findings = [finding("RSA", "src/pay/token.py", 4), finding("ECDSA", "src/new/sign.py", 8, hint="signature")]
    stale = scan(tmp_path, fail_on="none").stale_baseline
    assert stale == ["RSA pke at src/old/legacy.py"]
    code, message = write_baseline(str(tmp_path), "added in the signing rework")
    assert code == 0
    assert "1 kept the reason already in the file, 1 added, 1 no longer found and dropped" in message
    baseline = read_baseline(tmp_path / BASELINE_NAME)
    reasons = {entry["location"]: entry["reason"] for entry in baseline.entries}
    assert reasons == {"src/pay/token.py": "owned by payments", "src/new/sign.py": "added in the signing rework"}


def test_version_one_baseline_still_acknowledges_and_says_it_is_older(tmp_path: Path, detectors):
    detectors.findings = [finding("RSA", "src/pay/token.py", 4), finding("RSA", "src/pay/token.py", 9)]
    first = scan(tmp_path, fail_on="none")
    legacy = {
        "version": 1,
        "suppressions": [
            {"algorithm": "RSA", "id": first.assets[0].bom_ref, "location": "src/pay/token.py", "reason": "reviewed"}
        ],
    }
    (tmp_path / BASELINE_NAME).write_text(json.dumps(legacy), encoding="utf-8")
    # A version 1 entry carries no count, so it covers every place in the file, as it did in 0.1.
    result = scan(tmp_path)
    assert result.exit_code == 0 and result.assets[0].acknowledged
    assert not result.warnings
    detectors.findings.append(finding("ECDSA", "src/pay/sign.py", 3, hint="signature"))
    newer = scan(tmp_path)
    assert newer.exit_code == 1
    assert any("written by an earlier pqcscan" in warning for warning in newer.warnings)


def test_broken_baseline_stops_the_scan_with_a_sentence(tmp_path: Path, detectors):
    (tmp_path / BASELINE_NAME).write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="is not valid JSON"):
        scan(tmp_path)
    (tmp_path / BASELINE_NAME).write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="must be a JSON object"):
        scan(tmp_path)


def test_explicit_baseline_path_wins_over_the_one_in_the_tree(tmp_path: Path, detectors):
    detectors.findings = [finding("RSA", "src/pay/token.py", 4)]
    write_baseline(str(tmp_path), "owned by payments")
    empty = tmp_path / "elsewhere.json"
    empty.write_text(json.dumps({"version": 2, "suppressions": []}), encoding="utf-8")
    result = run_scan(str(tmp_path), tmp_path / "out", baseline=empty, fail_on="new-quantum-vulnerable", write=False)
    assert result.exit_code == 1
    missing = run_scan(
        str(tmp_path), tmp_path / "out", baseline=tmp_path / "absent.json", fail_on="new-quantum-vulnerable", write=False
    )
    # A named file that does not exist is "no baseline yet": reported, not failed.
    assert not missing.baseline_present and missing.exit_code == 0


def test_a_baseline_left_in_the_working_directory_still_gates_a_subdirectory(tmp_path: Path, detectors, monkeypatch):
    service = tmp_path / "services" / "api"
    service.mkdir(parents=True)
    detectors.findings = [finding("RSA", "src/pay/token.py", 4)]
    monkeypatch.chdir(tmp_path)
    # Where 0.1 put it: the working directory, with ids relative to the scanned directory.
    write_baseline("services/api", "owned by payments", tmp_path / BASELINE_NAME)
    result = run_scan("services/api", tmp_path / "out", fail_on="new-quantum-vulnerable", write=False)
    assert result.baseline_present and result.exit_code == 0
    assert any("does not exist" in warning and "move the file there" in warning for warning in result.warnings)
    # A directory outside the working directory does not borrow it.
    elsewhere = tmp_path.parent / (tmp_path.name + "-other")
    elsewhere.mkdir()
    outside = run_scan(str(elsewhere), tmp_path / "out", fail_on="new-quantum-vulnerable", write=False)
    assert not outside.baseline_present
