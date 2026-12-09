"""Subprocess helper for detector CLIs."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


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
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = _text(exc.stdout)
        stderr = _text(exc.stderr) or f"timed out after {timeout}s"
        return 124, stdout, stderr
    except FileNotFoundError:
        return 127, "", f"{command[0]} is not on PATH"
    return completed.returncode, completed.stdout, completed.stderr


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
