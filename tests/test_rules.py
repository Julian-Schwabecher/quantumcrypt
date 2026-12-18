"""The bundled Semgrep rules and the driver that runs them."""

from __future__ import annotations

import re
from pathlib import Path

from pqcscan.classify import classify
from pqcscan.detectors.semgrep import _batches, _finding, _snippet, _tags

RULES = Path("src/pqcscan/rules")
TAGS = ("$ALG", "$BITS", "$CURVE")


def rule_blocks() -> dict[str, str]:
    blocks: dict[str, str] = {}
    for path in sorted(RULES.glob("*.yaml")):
        for block in re.split(r"(?m)^  - id: ", path.read_text(encoding="utf-8"))[1:]:
            name, body = block.split("\n", 1)
            assert name not in blocks, f"rule id used twice: {name}"
            blocks[name.strip()] = body
    return blocks


def test_every_rule_names_an_algorithm_the_table_knows():
    blocks = rule_blocks()
    assert len(blocks) > 100
    for name, body in blocks.items():
        static = re.search(r"(?m)^      algorithm: (.+)$", body)
        message = re.search(r"(?m)^    message: (.+)$", body).group(1)
        carried = "alg=<" in message
        assert static or carried, f"{name} names no algorithm"
        if static:
            verdict = classify(static.group(1).strip().strip("\"'"))
            assert verdict.rule_id != "unspecified", f"{name}: {static.group(1)} matches no rule"


def test_no_metavariable_shadows_a_captured_value():
    # Semgrep fills `$C` inside an unbound `$CURVE`, leaving "cryptoURVE" in the message.
    for name, body in rule_blocks().items():
        message = re.search(r"(?m)^    message: (.+)$", body).group(1)
        used = {tag for tag in set(re.findall(r"\$[A-Z_][A-Z0-9_]*", message))}
        names = set(re.findall(r"\$[A-Z_][A-Z0-9_]*", body))
        for tag in used:
            shadows = [other for other in names if other != tag and tag.startswith(other)]
            assert not shadows, f"{name}: {shadows} is a prefix of {tag}"


def test_tags_ignore_what_the_rule_did_not_capture():
    assert _tags("RSA keygen. bits=<2048>") == {"bits": "2048"}
    assert _tags("RSA keygen. bits=<$BITS>") == {}
    assert _tags('JWT. alg=<"PS384"> curve=<$CURVE>') == {"alg": "PS384"}
    assert _tags("no tags here") == {}


def test_finding_reads_the_line_from_disk_and_the_values_from_the_message(tmp_path: Path):
    source = tmp_path / "src" / "token.py"
    source.parent.mkdir()
    source.write_text("import jwt\n\ntoken = jwt.encode(\n    payload, key, algorithm='PS384'\n)\n", encoding="utf-8")
    item = {
        "check_id": "src.pqcscan.rules.python-jwt-algorithm",
        "path": "./src/token.py",
        "start": {"line": 3},
        "end": {"line": 5},
        "extra": {
            # A logged-out Semgrep withholds both of these.
            "lines": "requires login",
            "metavars": None,
            "message": "This JWT algorithm is a quantum-vulnerable signature. alg=<PS384>",
            "metadata": {"primitive": "signature", "context": "auth-signing"},
        },
    }
    found = _finding(item, tmp_path, {})
    assert found.algorithm == "PS384"
    assert found.location.path == "src/token.py" and found.location.line == 3
    assert found.snippet == "token = jwt.encode(\npayload, key, algorithm='PS384'\n)"
    assert found.rule == "python-jwt-algorithm"
    sized = dict(item, extra=dict(item["extra"], message="RSA. bits=<4096>", metadata={"algorithm": "RSA"}))
    assert _finding(sized, tmp_path, {}).key_size == 4096
    odd = dict(item, extra=dict(item["extra"], message="RSA. bits=<key_bits>", metadata={"algorithm": "RSA"}))
    assert _finding(odd, tmp_path, {}).key_size is None
    nameless = dict(item, extra=dict(item["extra"], message="alg=<$ALG>", metadata={}))
    assert _finding(nameless, tmp_path, {}) is None
    assert _snippet(tmp_path, "missing.py", 3, 3, {}) == ""


def test_long_file_lists_are_split_before_the_command_line_limit():
    names = [f"services/module{index:05d}/src/main/java/com/example/Service{index:05d}.java" for index in range(9000)]
    batches = _batches(names)
    assert len(batches) > 1
    assert sum(len(batch) for batch in batches) == len(names)
    assert all(len(batch) <= 4000 for batch in batches)
    assert all(sum(len(name) + 1 for name in batch) <= 120_000 for batch in batches)
    assert batches[0][0].startswith("./")
    assert _batches([]) == []
