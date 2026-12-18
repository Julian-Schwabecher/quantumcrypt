"""Optional CBOMkit hook.

sonar-cryptography 1.7.0 is a SonarQube plugin, and cbomkit 2.3.0 is a service
with a UI. Neither is started by a default scan. Setting PQCSCAN_CBOMKIT=theia
runs cbomkit-theia 1.2 against the tree for certificates, OpenSSL config, and
java.security. The secrets plugin is not enabled. Theia 1.2 has no `keys`
plugin and refuses a list that names one; key files are read by the built-in
`keys` detector instead. Theia writes CycloneDX 1.7, which is read the same way.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from pqcscan.detectors import detector_timeout, run_command
from pqcscan.detectors.cyclonedx import findings_from_bom
from pqcscan.model import DetectorStatus, RawFinding


def scan(root: Path, timeout: int | None = None) -> tuple[list[RawFinding], DetectorStatus]:
    mode = os.environ.get("PQCSCAN_CBOMKIT", "").strip().lower()
    if mode != "theia":
        return [], DetectorStatus(
            "cbomkit",
            "disabled",
            "Off by default. sonar-cryptography 1.7.0 needs SonarQube; cbomkit 2.3.0 is a service. "
            "Set PQCSCAN_CBOMKIT=theia to scan certificates on disk with cbomkit-theia.",
        )
    executable = shutil.which("cbomkit-theia")
    if not executable:
        return [], DetectorStatus("cbomkit", "missing", "PQCSCAN_CBOMKIT=theia but cbomkit-theia is not on PATH.")
    code, stdout, stderr = run_command(
        [
            executable,
            "dir",
            "-p",
            "certificates,opensslconf,javasecurity",
            str(root),
        ],
        root,
        timeout if timeout is not None else detector_timeout(),
    )
    payload = _json_object(stdout)
    if payload is None:
        tail = " ".join((stderr or stdout).strip().splitlines()[-4:])[:400]
        return [], DetectorStatus("cbomkit", "error", f"exit {code}: {tail or 'no CBOM on stdout'}")
    findings = findings_from_bom(payload, "cbomkit")
    return findings, DetectorStatus("cbomkit", "ok", "cbomkit-theia dir, secrets plugin off", len(findings))


def _json_object(text: str) -> dict | None:
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        payload = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    if isinstance(payload, dict):
        return payload
    return None
