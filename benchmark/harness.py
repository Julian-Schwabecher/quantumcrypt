"""Score the labeled synthetic corpus.

Precision and recall are computed only where a line is labeled. Public
repositories are counted, not scored: they have no ground truth.

A label names its line with a `marker:` comment on that line, or with `line`
where the file cannot carry a comment, such as a certificate.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pqcscan.model import Asset  # noqa: E402
from pqcscan.report import is_fixture  # noqa: E402
from pqcscan.scan import run_scan  # noqa: E402

CORPUS = Path(__file__).resolve().parent / "corpus"
TRUTH = CORPUS / "ground-truth.json"
LINE_WINDOW = 0
LOCAL_TOOLS = ("semgrep", "config", "keys")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score pqcscan on the labeled corpus")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "results" / "summary.json")
    args = parser.parse_args(argv)
    summary = score_corpus()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _print(summary)
    product = summary["product"]
    if product["recall"] < 1 or product["precision"] < 1 or summary["negative_hits"]:
        return 1
    if summary["suppressed_misses"] or summary["fixture_misses"]:
        return 1
    return 0


def score_corpus() -> dict:
    result = run_scan(str(CORPUS), ROOT / "pqcscan-out", write=False, use_baseline=False)
    hits = _hits(result.assets)
    truth = json.loads(TRUTH.read_text(encoding="utf-8"))
    lines = _marker_lines(CORPUS)
    detectors = {status.name: status.state for status in result.statuses}
    code_hits = [hit for hit in hits if set(hit["sources"]) & set(LOCAL_TOOLS)]
    product = _score(truth["positives"] + truth.get("fixtures", []), code_hits, lines, tool=None)
    by_tool = {}
    for tool in (*LOCAL_TOOLS, "cdxgen"):
        labels = [
            label for label in truth["positives"] + truth.get("fixtures", []) if tool in label.get("tools", [])
        ]
        if not labels or detectors.get(tool) != "ok":
            by_tool[tool] = {"state": detectors.get(tool, "skipped"), "labels": len(labels)}
            continue
        by_tool[tool] = _score(labels, [hit for hit in hits if tool in hit["sources"]], lines, tool=tool)
    negatives = _negative_hits(truth["negatives"], [hit for hit in hits if not hit["suppressed"]], lines)
    suppressed_misses = _suppressed_misses(truth["suppressed"], hits, lines)
    fixture_misses = _fixture_misses(truth.get("fixtures", []), hits, lines)
    return {
        "detectors": [
            {"name": status.name, "state": status.state, "findings": status.finding_count, "detail": status.detail}
            for status in result.statuses
        ],
        "product": product,
        "by_tool": by_tool,
        "negative_controls": len(truth["negatives"]),
        "negative_hits": negatives,
        "false_positive_rate_on_labeled_negatives": (
            len(negatives) / len(truth["negatives"]) if truth["negatives"] else 0
        ),
        "suppressed_misses": suppressed_misses,
        "fixture_misses": fixture_misses,
        "finding_count": len(hits),
    }


def _hits(assets: list[Asset]) -> list[dict]:
    rows = []
    for asset in assets:
        occurrences = asset.occurrences or [None]
        for occurrence in occurrences:
            rows.append(
                {
                    "path": (occurrence.path if occurrence else asset.location_label).replace("\\", "/"),
                    "line": occurrence.line if occurrence else None,
                    "algorithm": asset.canonical,
                    "primitive": asset.primitive,
                    "classification": asset.classification,
                    "sources": list(asset.sources),
                    "suppressed": asset.suppressed,
                    "fixture": is_fixture(asset),
                }
            )
    return rows


def _marker_lines(root: Path) -> dict[tuple[str, str], int]:
    found: dict[tuple[str, str], int] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            match = re.search(r"marker:\s*([A-Za-z0-9_-]+)", line)
            if match:
                found[(relative, f"marker: {match.group(1)}")] = number
            if "rsa==" in line:
                found[(relative, "rsa==")] = number
    return found


def _score(labels: list[dict], hits: list[dict], lines: dict[tuple[str, str], int], tool: str | None) -> dict:
    used: set[int] = set()
    matched = 0
    missed = []
    active_indexes = [index for index, hit in enumerate(hits) if not hit["suppressed"]]
    for label in labels:
        line = _line(label, lines)
        found_at = None
        for index in active_indexes:
            if index in used:
                continue
            if _same(hits[index], label, line):
                found_at = index
                break
        if found_at is None:
            missed.append(f"{label['path']} {_name(label)} {label.get('algorithm', '')}")
        else:
            used.add(found_at)
            matched += 1
    extras = []
    for index in active_indexes:
        if index in used:
            continue
        hit = hits[index]
        if tool is not None and tool not in hit["sources"]:
            continue
        extras.append(f"{hit['path']}:{hit['line']} {hit['algorithm']} {hit['classification']} {','.join(hit['sources'])}")
    precision = matched / (matched + len(extras)) if matched or extras else 1.0
    recall = matched / len(labels) if labels else 1.0
    return {
        "labels": len(labels),
        "matched": matched,
        "missed": missed,
        "extras": extras,
        "precision": precision,
        "recall": recall,
    }


def _same(hit: dict, label: dict, line: int | None) -> bool:
    if Path(hit["path"]).as_posix() != label["path"] and not hit["path"].endswith(label["path"]):
        return False
    if label.get("algorithm") and hit["algorithm"] != label["algorithm"]:
        return False
    if label.get("primitive") and hit["primitive"] != label["primitive"]:
        return False
    if label.get("classification") and hit["classification"] != label["classification"]:
        return False
    if line is None or hit["line"] is None or abs(hit["line"] - line) > LINE_WINDOW:
        return False
    return True


def _negative_hits(labels: list[dict], hits: list[dict], lines: dict[tuple[str, str], int]) -> list[str]:
    bad = []
    for label in labels:
        line = _line(label, lines)
        for hit in hits:
            if line is None or hit["line"] is None:
                continue
            path_ok = Path(hit["path"]).as_posix() == label["path"] or hit["path"].endswith(label["path"])
            if path_ok and abs(hit["line"] - line) <= LINE_WINDOW:
                bad.append(f"{label['path']} {label['marker']} hit by {hit['algorithm']} at {hit['line']}")
    return bad


def _suppressed_misses(labels: list[dict], hits: list[dict], lines: dict[tuple[str, str], int]) -> list[str]:
    misses = []
    for label in labels:
        line = _line(label, lines)
        suppressed = [
            hit
            for hit in hits
            if hit["suppressed"] and _same(hit, label, line)
        ]
        active = [
            hit
            for hit in hits
            if not hit["suppressed"] and _same(hit, label, line)
        ]
        if active:
            misses.append(f"{label['path']} {label['marker']} was kept active")
        elif not suppressed:
            misses.append(f"{label['path']} {label['marker']} was not found")
    return misses


def _fixture_misses(labels: list[dict], hits: list[dict], lines: dict[tuple[str, str], int]) -> list[str]:
    """A fixture label must be found, and the report must park it as a test tree."""
    misses = []
    for label in labels:
        line = _line(label, lines)
        found = [hit for hit in hits if _same(hit, label, line)]
        if not found:
            misses.append(f"{label['path']} {_name(label)} was not found")
        elif not all(hit["fixture"] for hit in found):
            misses.append(f"{label['path']} {_name(label)} was not treated as a test tree")
    return misses


def _line(label: dict, lines: dict[tuple[str, str], int]) -> int | None:
    if isinstance(label.get("line"), int):
        return label["line"]
    return lines.get((label["path"], label.get("marker", "")))


def _name(label: dict) -> str:
    return label.get("marker") or f"line {label.get('line')}"


def _print(summary: dict) -> None:
    product = summary["product"]
    print(
        f"product precision {product['precision']:.3f} recall {product['recall']:.3f} "
        f"matched {product['matched']}/{product['labels']}"
    )
    if product["missed"]:
        print("missed:")
        for item in product["missed"]:
            print(f"  {item}")
    if product["extras"]:
        print("extras:")
        for item in product["extras"]:
            print(f"  {item}")
    for name, score in summary["by_tool"].items():
        if "precision" not in score:
            print(f"{name}: {score.get('state')}")
            continue
        print(
            f"{name} precision {score['precision']:.3f} recall {score['recall']:.3f} "
            f"matched {score['matched']}/{score['labels']}"
        )
    print(f"negative hits: {len(summary['negative_hits'])}")
    for item in summary["negative_hits"]:
        print(f"  {item}")
    for item in summary["suppressed_misses"]:
        print(f"suppressed miss: {item}")
    for item in summary["fixture_misses"]:
        print(f"fixture miss: {item}")


if __name__ == "__main__":
    raise SystemExit(main())
