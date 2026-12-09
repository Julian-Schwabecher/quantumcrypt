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
            f"files={rows[-1]['source_files']} {rows[-1]['seconds']}s",
            flush=True,
        )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"repos": rows}, indent=2) + "\n", encoding="utf-8")
    return 0


def scan_one(path: Path) -> dict:
    started = time.monotonic()
    result = run_scan(str(path), Path("/tmp/pqcscan-public-out") / path.name, fail_on="none", write=False)
    elapsed = round(time.monotonic() - started, 1)
    counts = Counter(asset.classification for asset in result.assets if not asset.suppressed)
    algorithms = Counter(
        asset.canonical
        for asset in result.assets
        if asset.classification == "quantum-vulnerable" and not asset.suppressed
    )
    samples = []
    for asset in result.assets:
        if asset.suppressed or asset.classification != "quantum-vulnerable":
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
        "source_files": _source_files(path),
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


def _source_files(path: Path) -> int:
    suffixes = {".py", ".java", ".go", ".js", ".ts", ".cs", ".conf", ".cnf"}
    count = 0
    for file in path.rglob("*"):
        if not file.is_file() or file.suffix.lower() not in suffixes:
            continue
        if any(part in {".git", "node_modules", "vendor", "testdata"} for part in file.parts):
            continue
        count += 1
    return count


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
