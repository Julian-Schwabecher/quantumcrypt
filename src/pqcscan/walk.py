"""Walk a tree without descending into dependency or build directories."""

from __future__ import annotations

import os
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "pqcscan-out",
    "site-packages",
    "venv",
}


def iter_files(root: Path, suffixes: tuple[str, ...], limit: int = 500) -> list[Path]:
    found: list[Path] = []
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix.lower() not in suffixes and path.name not in {"nginx.conf", "openssl.cnf"}:
                continue
            found.append(path)
            if len(found) >= limit:
                return found
    return found
