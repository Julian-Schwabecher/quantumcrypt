"""Run detectors, assemble one inventory, and write the reports."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from pqcscan.assemble import assemble
from pqcscan.cbom import dumps_bom
from pqcscan.detectors import cbomkit, cdxgen, configscan, semgrep
from pqcscan.detectors.sslyze import scan as scan_tls
from pqcscan.explain import explain_assets
from pqcscan.model import Asset, ScanResult
from pqcscan.report import html_report, is_fixture, markdown_report, sarif_report, terminal_report
from pqcscan.suggest import build_suggestions
from pqcscan.suppress import dump_baseline, load_baseline

_GIT_PREFIXES = ("https://", "http://", "ssh://", "git@")


def run_scan(
    target: str,
    output_dir: Path,
    *,
    baseline: Path | None = None,
    fail_on: str = "none",
    explain: bool = False,
    write: bool = True,
) -> ScanResult:
    root, cleanup = resolve_target(target)
    try:
        findings = []
        statuses = []
        for detector in (semgrep, cdxgen, configscan, cbomkit):
            found, status = detector.scan(root)
            findings.extend(found)
            statuses.append(status)
        present, entries, baseline_warnings = _baseline(baseline)
        assets, warnings = assemble(findings, root, entries)
        warnings = baseline_warnings + warnings
        result = ScanResult(
            root_name=root.name,
            assets=assets,
            statuses=statuses,
            warnings=warnings,
            suggestions=build_suggestions(root, assets),
            baseline_present=present,
        )
        try:
            result.explanations = explain_assets(assets, explain)
        except Exception as exc:
            result.warnings.append(f"Explain request failed: {exc}")
        result.exit_code = _exit_code(result, fail_on)
        if write:
            _write_outputs(output_dir, result)
        return result
    finally:
        if cleanup is not None:
            cleanup.cleanup()


def run_tls(targets: list[str], output_dir: Path, *, fail_on: str = "none") -> ScanResult:
    findings, status = scan_tls(targets)
    assets, warnings = assemble(findings, Path("."), [])
    result = ScanResult(
        root_name="tls",
        assets=assets,
        statuses=[status],
        warnings=warnings,
        baseline_present=False,
    )
    if status.state == "missing":
        result.exit_code = 2
    else:
        result.exit_code = _exit_code(result, fail_on)
    if status.state != "missing":
        _write_outputs(output_dir, result)
    return result


def write_baseline(target: str, reason: str, output: Path) -> tuple[int, str]:
    reason = reason.strip()
    if not reason:
        raise ValueError("A baseline reason is required.")
    result = run_scan(target, Path("pqcscan-out"), baseline=None, fail_on="none", write=False)
    semgrep_status = next((status for status in result.statuses if status.name == "semgrep"), None)
    if semgrep_status is None or semgrep_status.state != "ok":
        detail = semgrep_status.detail if semgrep_status else "semgrep did not run"
        return 2, f"Baseline was not written. {detail}"
    entries = []
    for asset in result.assets:
        if asset.classification != "quantum-vulnerable" or asset.suppressed:
            continue
        where = asset.location_label
        if asset.occurrences and asset.occurrences[0].path:
            where = asset.occurrences[0].path
        entries.append(
            {
                "algorithm": asset.canonical,
                "id": asset.bom_ref,
                "location": where,
                "reason": reason,
            }
        )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(dump_baseline(entries), encoding="utf-8")
    return 0, f"Wrote {len(entries)} quantum-vulnerable finding(s) to {output}"


def format_terminal(result: ScanResult) -> str:
    return terminal_report(result)


def resolve_target(target: str) -> tuple[Path, tempfile.TemporaryDirectory[str] | None]:
    if target.startswith(_GIT_PREFIXES):
        temporary = tempfile.TemporaryDirectory(prefix="pqcscan-clone-")
        clone = Path(temporary.name)
        completed = subprocess.run(
            ["git", "clone", "--depth", "1", target, str(clone)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if completed.returncode != 0:
            temporary.cleanup()
            detail = (completed.stderr or completed.stdout or "git clone failed").strip()
            raise RuntimeError(detail.splitlines()[-1])
        return clone, temporary
    path = Path(target).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Path does not exist: {path}")
    if not path.is_dir():
        raise FileNotFoundError(f"Scan target is not a directory: {path}")
    return path, None


def _baseline(path: Path | None) -> tuple[bool, list[dict[str, str]], list[str]]:
    if path is None:
        return False, [], []
    if not path.is_absolute():
        path = Path.cwd() / path
    return load_baseline(path)


def _exit_code(result: ScanResult, fail_on: str) -> int:
    semgrep_status = next((status for status in result.statuses if status.name == "semgrep"), None)
    if semgrep_status is not None and semgrep_status.state != "ok":
        return 2
    quantum = [
        asset
        for asset in result.assets
        if asset.classification == "quantum-vulnerable" and not asset.suppressed and not is_fixture(asset)
    ]
    if fail_on == "quantum-vulnerable":
        return 1 if quantum else 0
    if fail_on == "new-quantum-vulnerable":
        if not result.baseline_present:
            return 0
        return 1 if any(not asset.acknowledged for asset in quantum) else 0
    return 0


def _write_outputs(output_dir: Path, result: ScanResult) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "cbom.json").write_text(dumps_bom(result), encoding="utf-8")
    (output_dir / "report.md").write_text(markdown_report(result), encoding="utf-8")
    (output_dir / "report.html").write_text(html_report(result), encoding="utf-8")
    (output_dir / "report.sarif").write_text(sarif_report(result), encoding="utf-8")
    if result.suggestions:
        (output_dir / "suggestions.md").write_text(result.suggestions, encoding="utf-8")


def active_quantum(assets: list[Asset]) -> list[Asset]:
    return [asset for asset in assets if asset.classification == "quantum-vulnerable" and not asset.suppressed]
