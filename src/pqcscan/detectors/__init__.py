"""Subprocess helper for detector CLIs."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

_DEFAULT_TIMEOUT = 600


def detector_timeout() -> int:
    """Seconds one detector process may run. PQCSCAN_TIMEOUT overrides the default."""
    raw = os.environ.get("PQCSCAN_TIMEOUT", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return _DEFAULT_TIMEOUT


def run_command(command: list[str], cwd: Path, timeout: int, extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    env = os.environ.copy()
    env.pop("CDXGEN_SERVER_URL", None)
    if extra_env:
        env.update(extra_env)
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = _text(exc.stdout)
        stderr = _text(exc.stderr)
        note = f"timed out after {timeout}s. Set PQCSCAN_TIMEOUT to allow more."
        return 124, stdout, f"{stderr}\n{note}".strip()
    except FileNotFoundError:
        return 127, "", f"{command[0]} is not on PATH"
    return completed.returncode, completed.stdout, completed.stderr


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
