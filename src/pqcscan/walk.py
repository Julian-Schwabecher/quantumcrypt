"""Pick the files a scan reads.

One listing feeds every local detector and the coverage note, so the report can
say what was read and what was not. Semgrep's own ignore defaults drop `tests/`,
`*_test.go`, and `# nosemgrep` lines without telling anyone; this module hands
Semgrep an explicit file list instead, and test trees are parked by the report,
where they are counted.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".gradle",
    ".hg",
    ".mypy_cache",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".ruff_cache",
    ".svn",
    ".terraform",
    ".tox",
    ".venv",
    "__pycache__",
    "bower_components",
    "build",
    "dist",
    "node_modules",
    "obj",
    "pqcscan-out",
    "site-packages",
    "target",
    "vendor",
    "venv",
}

# Skipped without a word: version control, caches, and virtual environments.
# Everything else in SKIP_DIRS is named in the coverage note when it is skipped.
_SILENT_SKIPS = {
    ".git",
    ".gradle",
    ".hg",
    ".mypy_cache",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".ruff_cache",
    ".svn",
    ".terraform",
    ".tox",
    ".venv",
    "__pycache__",
    "pqcscan-out",
    "site-packages",
    "venv",
}

# A file larger than this is not read. The count is reported.
MAX_BYTES = 1_000_000

# Extensions with bundled rules, and the name the report prints.
LANGUAGES = {
    ".py": "Python",
    ".go": "Go",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".cs": "C#",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".rb": "Ruby",
    ".php": "PHP",
    ".rs": "Rust",
}

# Extensions the scan recognizes and has no rules for. They are counted so a
# clean log cannot be read as "this language has no RSA".
UNCOVERED = {
    ".c": "C/C++",
    ".h": "C/C++",
    ".cc": "C/C++",
    ".cpp": "C/C++",
    ".cxx": "C/C++",
    ".hpp": "C/C++",
    ".hh": "C/C++",
    ".swift": "Swift",
    ".scala": "Scala",
    ".dart": "Dart",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".groovy": "Groovy",
    ".pl": "Perl",
    ".pm": "Perl",
}

_CONFIG_SUFFIXES = {".conf", ".cnf", ".cfg"}
_CONFIG_NAMES = {"nginx.conf", "openssl.cnf", "haproxy.cfg", "httpd.conf", "apache2.conf", "ssl.conf"}
_CONFIG_DIRS = {"sites-available", "sites-enabled", "conf.d"}
_KEY_SUFFIXES = {".pem", ".crt", ".cer", ".cert", ".key", ".pub", ".csr", ".p8", ".pk8", ".der"}
_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys"}


@dataclass
class Tree:
    root: Path
    sources: list[Path] = field(default_factory=list)
    configs: list[Path] = field(default_factory=list)
    key_files: list[Path] = field(default_factory=list)
    languages: dict[str, int] = field(default_factory=dict)
    uncovered: dict[str, int] = field(default_factory=dict)
    oversized: int = 0
    listing: str = "walk"
    skipped_dirs: set[str] = field(default_factory=set)

    def relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()


def collect(root: Path) -> Tree:
    root = root.resolve()
    tree = Tree(root=root)
    names = _git_files(root)
    if names is None:
        names = _walk_files(root, tree.skipped_dirs)
    else:
        tree.listing = "git"
    for name in sorted(set(names)):
        parts = name.split("/")
        skip_at = next((index for index, part in enumerate(parts[:-1]) if part in SKIP_DIRS), None)
        if skip_at is not None:
            if parts[skip_at] not in _SILENT_SKIPS and _kind(parts):
                tree.skipped_dirs.add("/".join(parts[: skip_at + 1]))
            continue
        kind = _kind(parts)
        if not kind:
            continue
        path = root / name
        try:
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
        except OSError:
            continue
        if kind.startswith("uncovered:"):
            label = kind.split(":", 1)[1]
            tree.uncovered[label] = tree.uncovered.get(label, 0) + 1
            continue
        if size > MAX_BYTES:
            tree.oversized += 1
            continue
        if kind == "config":
            tree.configs.append(path)
        elif kind == "key":
            tree.key_files.append(path)
        else:
            tree.sources.append(path)
            tree.languages[kind] = tree.languages.get(kind, 0) + 1
    return tree


def _kind(parts: list[str]) -> str:
    name = parts[-1]
    lowered = name.lower()
    suffix = Path(lowered).suffix
    if lowered.endswith(".min.js"):
        return ""
    if suffix in LANGUAGES:
        return LANGUAGES[suffix]
    if suffix in _CONFIG_SUFFIXES or lowered in _CONFIG_NAMES or ".conf." in lowered:
        return "config"
    if len(parts) > 1 and parts[-2].lower() in _CONFIG_DIRS and not suffix:
        return "config"
    if suffix in _KEY_SUFFIXES or lowered in _KEY_NAMES:
        return "key"
    if suffix in UNCOVERED:
        return "uncovered:" + UNCOVERED[suffix]
    return ""


def _git_files(root: Path) -> list[str] | None:
    """Tracked files plus untracked files git does not ignore. None when git cannot say."""
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    names = [item for item in completed.stdout.decode("utf-8", errors="surrogateescape").split("\0") if item]
    if not names:
        # An empty listing also happens when the directory sits inside an ignored
        # path of an outer repository. Fall back to reading the directory.
        return None
    return names


def _walk_files(root: Path, skipped: set[str]) -> list[str]:
    names: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath)
        for name in dirnames:
            if name in SKIP_DIRS and name not in _SILENT_SKIPS:
                skipped.add((base / name).relative_to(root).as_posix())
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            names.append((base / name).relative_to(root).as_posix())
    return names
