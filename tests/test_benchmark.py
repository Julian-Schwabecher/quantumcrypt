"""The labeled corpus, scored with the real Semgrep binary."""

import re
from pathlib import Path

from benchmark.harness import CORPUS, score_corpus
from pqcscan.detectors import semgrep


def test_labeled_corpus_is_exact():
    summary = score_corpus()
    assert summary["negative_hits"] == []
    assert summary["suppressed_misses"] == []
    assert summary["fixture_misses"] == []
    assert summary["product"]["missed"] == []
    assert summary["product"]["extras"] == []
    assert summary["product"]["recall"] == 1
    assert summary["product"]["precision"] == 1
    assert summary["product"]["labels"] > 200
    assert summary["negative_controls"] >= 18


def test_every_bundled_rule_fires_on_the_corpus():
    findings, status = semgrep.scan(CORPUS)
    assert status.state == "ok", status.detail
    fired = {finding.rule for finding in findings}
    declared = set()
    for path in Path("src/pqcscan/rules").glob("*.yaml"):
        declared.update(re.findall(r"(?m)^  - id: (\S+)", path.read_text(encoding="utf-8")))
    assert declared - fired == set()
    assert fired - declared == set()


def test_test_trees_and_nosemgrep_lines_are_read():
    findings, _status = semgrep.scan(CORPUS)
    places = {finding.location.path for finding in findings}
    # Semgrep's own defaults would drop all three of these without saying so.
    assert "planted-fixtures/tests/test_keys.py" in places
    assert "planted-fixtures/service/token_test.go" in places
    assert "planted-fixtures/service/nosem.py" in places
    assert all(finding.snippet and finding.snippet != "requires login" for finding in findings)
