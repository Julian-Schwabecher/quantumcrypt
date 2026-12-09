"""Replace the pull-request comment that carries the PQC Scan report.

The workflow sets REPORT, REPO, PR, and GH_TOKEN. A missing report exits
quietly so a crashed scan still reaches the status step.
"""

from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path

MARKER = "<!-- pqcscan-report -->"


def main() -> int:
    report = Path(os.environ.get("REPORT", ""))
    if not report.is_file():
        return 0
    text = report.read_text(encoding="utf-8")
    if len(text) > 60000:
        text = text[:60000] + "\n\nThe rest is in the pqcscan-report artifact.\n"
    body = MARKER + "\n" + text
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
        with urllib.request.urlopen(request) as response:
            return json.load(response)

    base = f"https://api.github.com/repos/{repo}/issues/{pull}/comments"
    existing = call("GET", base + "?per_page=100")
    match = next((item for item in existing if MARKER in (item.get("body") or "")), None)
    if match:
        call("PATCH", f"https://api.github.com/repos/{repo}/issues/comments/{match['id']}", {"body": body})
    else:
        call("POST", base, {"body": body})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
