"""Scan local checkouts of public repositories and write an inventory summary.

Precision is not computed here. These trees have no line-level ground truth.
The labeled corpus remains the precision and recall measurement.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pqcscan.report import is_fixture  # noqa: E402
from pqcscan.scan import run_scan  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: public_scan.py OUTPUT.json DIR [DIR ...]", file=sys.stderr)
        return 2
    output = Path(argv[1])
    rows = []
    for raw in argv[2:]:
        path = Path(raw).resolve()
        rows.append(scan_one(path))
        print(
            f"{rows[-1]['name']}: qv={rows[-1]['quantum_vulnerable']} "
            f"weak={rows[-1]['weakened']} pqc={rows[-1]['pqc_ready']} "
            f"tests={rows[-1]['test_tree_findings']} files={rows[-1]['source_files']} {rows[-1]['seconds']}s",
            flush=True,
        )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"repos": rows}, indent=2) + "\n", encoding="utf-8")
    return 0


def scan_one(path: Path) -> dict:
    started = time.monotonic()
    # A repository's own baseline would hide what this count is for.
    result = run_scan(str(path), Path("pqcscan-out"), fail_on="none", write=False, use_baseline=False)
    elapsed = round(time.monotonic() - started, 1)
    live = [asset for asset in result.assets if not asset.suppressed and not is_fixture(asset)]
    counts = Counter(asset.classification for asset in live)
    algorithms = Counter(asset.canonical for asset in live if asset.classification == "quantum-vulnerable")
    samples = []
    for asset in live:
        if asset.classification != "quantum-vulnerable":
            continue
        where = asset.location_label
        if asset.occurrences and asset.occurrences[0].path:
            where = asset.occurrences[0].path
            if asset.occurrences[0].line:
                where = f"{where}:{asset.occurrences[0].line}"
        samples.append({"algorithm": asset.canonical, "primitive": asset.primitive, "where": where, "sources": asset.sources})
        if len(samples) == 8:
            break
    commit = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return {
        "name": path.name,
        "commit": commit,
        "source_files": sum(result.coverage.languages.values()) if result.coverage else 0,
        "languages": dict(result.coverage.languages) if result.coverage else {},
        "no_rules_for": dict(result.coverage.uncovered) if result.coverage else {},
        "test_tree_findings": sum(1 for asset in result.assets if is_fixture(asset)),
        "seconds": elapsed,
        "quantum_vulnerable": counts.get("quantum-vulnerable", 0),
        "weakened": counts.get("weakened", 0),
        "pqc_ready": counts.get("pqc-ready", 0),
        "acceptable": counts.get("acceptable", 0),
        "unspecified": counts.get("unspecified", 0),
        "algorithms": dict(algorithms.most_common()),
        "detectors": [
            {"name": status.name, "state": status.state, "findings": status.finding_count, "detail": status.detail}
            for status in result.statuses
        ],
        "samples": samples,
    }


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
