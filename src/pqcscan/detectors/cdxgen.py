"""cdxgen 13 with crypto assets, forced to CycloneDX 1.6, and kept offline.

The `cbom` alias is not used: it turns on evidence, deep search, formulation,
and spec 1.7. Primitive labels from cdxgen are hints. Classification recomputes
them, because 13.9.0 has mislabeled JavaScript primitives (cdxgen#4917).
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from pqcscan.detectors import run_command
from pqcscan.detectors.cyclonedx import findings_from_bom
from pqcscan.model import DetectorStatus, RawFinding


def scan(root: Path, timeout: int = 180) -> tuple[list[RawFinding], DetectorStatus]:
    executable = shutil.which("cdxgen") or shutil.which("cbom")
    if not executable or Path(executable).name == "cbom":
        # `cbom` forces spec 1.7 plus evidence and formulation. Require `cdxgen`.
        executable = shutil.which("cdxgen")
    if not executable:
        return [], DetectorStatus(
            "cdxgen",
            "skipped",
            "cdxgen is not on PATH. Install @cdxgen/cdxgen 13.9.0. Source scanning continues with semgrep.",
        )
    with tempfile.TemporaryDirectory(prefix="pqcscan-cdxgen-") as temporary:
        output = Path(temporary) / "cdxgen.json"
        command = [
            executable,
            "--include-crypto",
            "--spec-version",
            "1.6",
            "--no-install-deps",
            "--no-include-formulation",
            "--lifecycle",
            "pre-build",
            "--no-validate",
            "--quiet",
            "--no-progress",
            "-o",
            str(output),
            str(root),
        ]
        code, _stdout, stderr = run_command(
            command,
            root,
            timeout,
            {"FETCH_LICENSE": "false", "CDXGEN_FETCH_LICENSE": "false", "CDXGEN_NO_PROGRESS": "1"},
        )
        if not output.is_file():
            tail = " ".join(stderr.strip().splitlines()[-4:])[:500]
            return [], DetectorStatus("cdxgen", "error", f"exit {code}: {tail or 'no BOM written'}")
        try:
            document = json.loads(output.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return [], DetectorStatus("cdxgen", "error", f"BOM was not JSON: {exc}")
    findings = findings_from_bom(document, "cdxgen")
    detail = "include-crypto, spec 1.6, no dependency install, no formulation"
    if code not in {0}:
        detail += f"; exit {code}"
    return findings, DetectorStatus("cdxgen", "ok", detail, len(findings))
