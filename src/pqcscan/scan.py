"""Run detectors, assemble one inventory, and write the reports."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from pqcscan import __version__
from pqcscan.assemble import apply_baseline, assemble
from pqcscan.cbom import dumps_bom
from pqcscan.detectors import cbomkit, cdxgen, configscan, keyfiles, semgrep
from pqcscan.detectors.sslyze import scan as scan_tls
from pqcscan.detectors.sslyze import split_target
from pqcscan.explain import explain_assets
from pqcscan.model import Asset, Coverage, DetectorStatus, RawFinding, ScanResult
from pqcscan.report import (
    comment_report,
    html_report,
    is_fixture,
    markdown_report,
    sarif_report,
    terminal_report,
)
from pqcscan.suggest import build_suggestions
from pqcscan.suppress import BASELINE_NAME, Baseline, dump_baseline, read_baseline
from pqcscan.walk import Tree, collect

_GIT_PREFIXES = ("https://", "http://", "ssh://", "git@")
_TOOL = f"pqcscan {__version__}"


def run_scan(
    target: str,
    output_dir: Path,
    *,
    baseline: Path | None = None,
    fail_on: str = "none",
    explain: bool = False,
    write: bool = True,
    use_baseline: bool = True,
) -> ScanResult:
    """Scan a directory or a git URL.

    With no `baseline` path, the file at the scan root is used when it exists.
    Finding ids are built from paths relative to that root, so that is the only
    place a baseline for this tree can live.
    """
    root, cleanup = resolve_target(target)
    try:
        tree = collect(root)
        findings, statuses = _detect(root, tree)
        ran = {status.name for status in statuses if status.state == "ok"}
        assets, warnings = assemble(findings, root)
        loaded = _baseline(baseline, root, remote=cleanup is not None) if use_baseline else Baseline()
        stale = apply_baseline(assets, loaded, ran) if loaded.present else []
        result = ScanResult(
            root_name=root.name,
            assets=assets,
            statuses=statuses,
            warnings=loaded.warnings + warnings + _baseline_warnings(loaded, assets, ran),
            suggestions=build_suggestions(root, assets, tree),
            baseline_present=loaded.present,
            coverage=Coverage(
                languages=dict(sorted(tree.languages.items())),
                uncovered=dict(sorted(tree.uncovered.items())),
                configs=len(tree.configs),
                key_files=len(tree.key_files),
                oversized=tree.oversized,
                listing=tree.listing,
                skipped_dirs=sorted(tree.skipped_dirs),
            ),
            stale_baseline=stale,
            sarif_prefix=_git_prefix(root) if cleanup is None else "",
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


def run_tls(
    targets: list[str],
    output_dir: Path,
    *,
    fail_on: str = "none",
    require_hybrid: bool = False,
) -> ScanResult:
    findings, status = scan_tls(targets)
    assets, warnings = assemble(findings, Path("."))
    result = ScanResult(
        root_name="tls",
        assets=assets,
        statuses=[status],
        warnings=warnings,
        baseline_present=False,
        mode="tls",
        require_hybrid=require_hybrid,
    )
    if status.state in {"missing", "error"}:
        result.exit_code = 2
    else:
        # A listener has no baseline, so "new" means every quantum-vulnerable fact it offers.
        gate = "quantum-vulnerable" if fail_on == "new-quantum-vulnerable" else fail_on
        result.exit_code = _exit_code(result, gate)
        if require_hybrid and result.exit_code == 0 and hosts_without_hybrid(result, targets):
            result.exit_code = 1
    if status.state != "missing":
        _write_outputs(output_dir, result)
    return result


def hosts_without_hybrid(result: ScanResult, targets: list[str]) -> list[str]:
    """Scanned listeners that offered no ML-KEM group, hybrid or pure. An unreachable host counts."""
    offered = {
        asset.location_label
        for asset in result.assets
        if asset.location_kind == "host"
        and asset.classification == "pqc-ready"
        and asset.primitive in {"combiner", "kem"}
    }
    missing = []
    for target in targets:
        try:
            host, port = split_target(target)
        except ValueError:
            continue
        label = f"{host}:{port}"
        if label not in offered and label not in missing:
            missing.append(label)
    return missing


def write_baseline(target: str, reason: str, output: Path | None = None) -> tuple[int, str]:
    """Record today's quantum-vulnerable findings. Entries already in the file keep their reason."""
    reason = reason.strip()
    if not reason:
        raise ValueError("A baseline reason is required.")
    if output is None:
        output = default_baseline_path(target)
    result = run_scan(target, Path("pqcscan-out"), baseline=None, fail_on="none", write=False, use_baseline=False)
    semgrep_status = next((status for status in result.statuses if status.name == "semgrep"), None)
    if semgrep_status is None or semgrep_status.state != "ok":
        detail = semgrep_status.detail if semgrep_status else "semgrep did not run"
        return 2, f"Baseline was not written. {detail}"
    previous = read_baseline(output)
    ran = {status.name for status in result.statuses if status.state == "ok"}
    entries = []
    kept = 0
    for asset in result.assets:
        if asset.classification != "quantum-vulnerable" or asset.suppressed or is_fixture(asset):
            continue
        where = asset.location_label
        if asset.occurrences and asset.occurrences[0].path:
            where = asset.occurrences[0].path
        earlier = previous.entry(asset.bom_ref)
        if earlier is not None:
            kept += 1
        entries.append(
            {
                "algorithm": asset.canonical,
                "id": asset.bom_ref,
                "location": where,
                "occurrences": asset.lines(ran) or asset.lines() or 1,
                "primitive": asset.primitive,
                "reason": earlier["reason"] if earlier is not None else reason,
            }
        )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(dump_baseline(entries, detectors=sorted(ran), written_by=_TOOL), encoding="utf-8")
    message = f"Wrote {len(entries)} quantum-vulnerable finding(s) to {output}"
    if previous.present:
        dropped = len({entry["id"] for entry in previous.entries} - {entry["id"] for entry in entries})
        message += (
            f". {kept} kept the reason already in the file, {len(entries) - kept} added, "
            f"{dropped} no longer found and dropped"
        )
    return 0, message


def default_baseline_path(target: str) -> Path:
    """Beside the scanned tree. A git URL has no local tree, so the working directory is used."""
    if target.startswith(_GIT_PREFIXES):
        return Path(BASELINE_NAME)
    return Path(target).resolve() / BASELINE_NAME


def format_terminal(result: ScanResult, *, suggestions_dir: str | None = None) -> str:
    return terminal_report(result, suggestions_dir=suggestions_dir)


def resolve_target(target: str) -> tuple[Path, tempfile.TemporaryDirectory[str] | None]:
    if target.startswith(_GIT_PREFIXES):
        temporary = tempfile.TemporaryDirectory(prefix="pqcscan-clone-")
        clone = Path(temporary.name) / _clone_dirname(target)
        try:
            completed = subprocess.run(
                ["git", "clone", "--depth", "1", "--", target, str(clone)],
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            temporary.cleanup()
            raise RuntimeError(f"git clone of {target} timed out after 300s") from exc
        except FileNotFoundError as exc:
            temporary.cleanup()
            raise RuntimeError("git is not on PATH, so a git URL cannot be scanned") from exc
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


def _detect(root: Path, tree: Tree) -> tuple[list[RawFinding], list[DetectorStatus]]:
    findings: list[RawFinding] = []
    statuses: list[DetectorStatus] = []
    for run in (
        lambda: semgrep.scan(root, tree),
        lambda: cdxgen.scan(root),
        lambda: configscan.scan(root, tree),
        lambda: keyfiles.scan(root, tree),
        lambda: cbomkit.scan(root),
    ):
        found, status = run()
        findings.extend(found)
        statuses.append(status)
    return findings, statuses


def _clone_dirname(target: str) -> str:
    raw = target.strip()
    if raw.startswith("git@") and ":" in raw:
        raw = raw.split(":", 1)[1]
    segment = raw.rstrip("/").rsplit("/", 1)[-1]
    if segment.lower().endswith(".git"):
        segment = segment[:-4]
    cleaned = "".join(char if char.isalnum() or char in "._-" else "-" for char in segment)
    name = cleaned.strip(".-")[:80].strip(".-")
    return name or "repository"


def _baseline(path: Path | None, root: Path, *, remote: bool = False) -> Baseline:
    """An explicit path, else the file at the scan root, else the one 0.1 wrote to the working directory.

    The working-directory file is used only for a subdirectory of the working
    directory, or a git URL, which is where `baseline write` put it.
    """
    if path is not None:
        if not path.is_absolute():
            path = Path.cwd() / path
        return read_baseline(path)
    local = root / BASELINE_NAME
    if local.exists():
        return read_baseline(local)
    here = Path.cwd().resolve()
    fallback = here / BASELINE_NAME
    if not fallback.exists() or not (remote or root.resolve().is_relative_to(here)):
        return Baseline()
    loaded = read_baseline(fallback)
    if not remote:
        loaded.warnings.append(
            f"Using {fallback}, because {local} does not exist. Finding ids are relative to the scanned "
            f"directory, so move the file there, or pass --baseline to keep it where it is."
        )
    return loaded


def _baseline_warnings(baseline: Baseline, assets: list[Asset], ran: set[str]) -> list[str]:
    """Say when the baseline and this scan are not comparing like with like."""
    if not baseline.present:
        return []
    warnings: list[str] = []
    outside = [asset for asset in assets if asset.outside_baseline and not is_fixture(asset)]
    if outside:
        fresh = sorted({source for asset in outside for source in asset.sources})
        warnings.append(
            f"{', '.join(fresh)} ran in this scan and did not run when the baseline was written. "
            f"{len(outside)} finding(s) only it can see are listed and do not fail this run. "
            "Run `pqcscan baseline write` where it is installed to settle them."
        )
    if baseline.detectors is not None:
        absent = sorted(baseline.detectors - ran)
        if absent:
            warnings.append(
                f"The baseline was written with {', '.join(absent)}, which did not run in this scan. "
                "Baseline entries only it can see were not checked."
            )
    new = [
        asset
        for asset in assets
        if asset.classification == "quantum-vulnerable"
        and not asset.suppressed
        and not asset.acknowledged
        and not asset.outside_baseline
        and not is_fixture(asset)
    ]
    if new and baseline.written_by != _TOOL:
        writer = baseline.written_by or "an earlier pqcscan"
        warnings.append(
            f"The baseline was written by {writer}. This is {_TOOL}. A newer rule set sees uses an older one "
            "missed, so a finding that reads as new may be an old use. Review the list, then run "
            "`pqcscan baseline write`."
        )
    return warnings


def _git_prefix(root: Path) -> str:
    """Path of the scan root inside its repository, so SARIF locations resolve on the forge."""
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--show-prefix"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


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
        return 1 if any(not asset.acknowledged and not asset.outside_baseline for asset in quantum) else 0
    return 0


def _write_outputs(output_dir: Path, result: ScanResult) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "cbom.json").write_text(dumps_bom(result), encoding="utf-8")
    (output_dir / "report.md").write_text(markdown_report(result), encoding="utf-8")
    (output_dir / "report.html").write_text(html_report(result), encoding="utf-8")
    (output_dir / "report.sarif").write_text(sarif_report(result), encoding="utf-8")
    (output_dir / "comment.md").write_text(comment_report(result), encoding="utf-8")
    suggestions = output_dir / "suggestions.md"
    if result.suggestions:
        suggestions.write_text(result.suggestions, encoding="utf-8")
    elif suggestions.is_file():
        # A draft from an earlier run would read as current.
        suggestions.unlink()
