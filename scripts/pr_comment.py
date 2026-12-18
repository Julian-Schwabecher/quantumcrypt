"""Replace the pull-request comment that carries the PQC Scan tickets.

The workflow sets REPORT, REPO, PR, and GH_TOKEN. A missing report exits
quietly so a crashed scan still reaches the status step. A pull request from a
fork has a read-only token; that is reported in one line and is not an error
of the scan.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

MARKER = "<!-- pqcscan-report -->"
LIMIT = 60000
PAGE = 100
MAX_PAGES = 30
API = "https://api.github.com"


def body_for(text: str) -> str:
    if len(text) > LIMIT:
        text = text[:LIMIT] + "\n\nThe rest is in the pqcscan-report artifact.\n"
    return MARKER + "\n" + text


def find_comment(call, repo: str, pull: str) -> dict | None:
    """Walk every page. A busy pull request has more than one page of comments."""
    for page in range(1, MAX_PAGES + 1):
        batch = call("GET", f"{API}/repos/{repo}/issues/{pull}/comments?per_page={PAGE}&page={page}")
        if not isinstance(batch, list):
            return None
        for item in batch:
            if MARKER in (item.get("body") or ""):
                return item
        if len(batch) < PAGE:
            return None
    return None


def main() -> int:
    report = Path(os.environ.get("REPORT", ""))
    if not report.is_file():
        return 0
    body = body_for(report.read_text(encoding="utf-8"))
    token = os.environ["GH_TOKEN"]
    repo = os.environ["REPO"]
    pull = os.environ["PR"]
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "pqcscan",
        "Content-Type": "application/json",
    }

    def call(method: str, url: str, payload: dict | None = None):
        data = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)

    try:
        existing = find_comment(call, repo, pull)
        if existing:
            call("PATCH", f"{API}/repos/{repo}/issues/comments/{existing['id']}", {"body": body})
        else:
            call("POST", f"{API}/repos/{repo}/issues/{pull}/comments", {"body": body})
    except urllib.error.HTTPError as exc:
        hint = " The token cannot write to this pull request, which is normal for a fork." if exc.code == 403 else ""
        sys.stderr.write(f"The comment was not posted: HTTP {exc.code}.{hint} The tickets are in the job summary.\n")
        return 1
    except urllib.error.URLError as exc:
        sys.stderr.write(f"The comment was not posted: {exc.reason}. The tickets are in the job summary.\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
