"""Terminal, Markdown, pull-request, HTML, and SARIF reports.

All of them are pure functions of the scan result, and all of them are built
from the same tickets, so the five findings on the terminal are the five in the
pull-request comment and the first five in the HTML file.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from collections import defaultdict
from dataclasses import dataclass

from pqcscan import __version__
from pqcscan.model import Asset, ScanResult
from pqcscan.rank import recommended_action

_EFFORT = {"S": 1, "M": 2, "L": 3}
_TICKET_CAP = 5
_HOME = "https://github.com/Julian-Schwabecher/quantumcrypt"
_FIXTURE_DIRS = {
    "__mocks__",
    "__tests__",
    "e2e",
    "fixtures",
    "mocks",
    "spec",
    "specs",
    "test",
    "testdata",
    "testing",
    "tests",
    "vectors",
}
# Test files that sit beside the code they test.
_FIXTURE_FILE = re.compile(
    r"^(test_.*\.py|conftest\.py|.*_test\.(py|go|rb|rs)|.*_spec\.rb|.*\.(test|spec)\.[cm]?[jt]sx?"
    r"|.*Tests?\.(java|kt|cs|php))$"
)
_DISCLAIMER = (
    "This is an inventory from a rule table. It is not a result under NIST IR 8547, "
    "FIPS 203, FIPS 204, FIPS 205, CCCS ITSM.40.001, or ITSP.40.111."
)
_GREEN = "A green run is not a finished migration. It means this diff added no quantum-vulnerable use."
_NEXT = (
    'Next: pqcscan baseline write <path> --reason "why these stay for now" '
    "and commit .pqcscan-baseline.json. CI fails only on findings that file does not name."
)
_NEXT_MD = (
    'Next: `pqcscan baseline write <path> --reason "why these stay for now"` '
    "and commit `.pqcscan-baseline.json`. CI fails only on findings that file does not name."
)
_SENTENCE = re.compile(r"(?<=[.])\s+(?=[A-Z])")


def is_fixture(asset: Asset) -> bool:
    """True for a finding in a test tree or a test file. It is counted and never ticketed."""
    if asset.location_kind != "file":
        return False
    parts = _path(asset).replace("\\", "/").split("/")
    if {part.lower() for part in parts[:-1]} & _FIXTURE_DIRS:
        return True
    return bool(_FIXTURE_FILE.match(parts[-1]))


def past_2031(asset: Asset) -> str:
    """yes, question, unknown, or n/a. Unknown stays unknown, and a signature is never a yes."""
    if asset.primitive == "signature" or asset.asset_type == "certificate":
        return "n/a"
    if asset.context == "tls-ingress" and asset.primitive in {"key-agree", "kem", "combiner"} and not asset.material:
        # A key file near a TLS config is still a file: what it protects is not visible.
        return "yes"
    if any(word in _path(asset).lower() for word in ("backup", "archive", "retention")):
        return "question"
    return "unknown"


_PAST_2031_TEXT = {
    "yes": "yes, key agreement on a TLS listener",
    "question": "question for the service owner, the path looks like a backup",
    "unknown": "unknown until someone writes the data lifetime down",
    "n/a": "not applicable, a signature is not a harvest-now-decrypt-later exposure",
}


def work_type(asset: Asset) -> str:
    if asset.location_kind == "package":
        if asset.location_label.startswith("pkg:"):
            return "dependency"
        return "name only, no source line"
    if asset.material:
        return "SSH key file" if asset.context == "ssh" else "key file"
    if asset.asset_type == "certificate":
        return "certificate"
    if asset.primitive in {"key-agree", "kem", "combiner"}:
        return "TLS key agreement" if asset.context == "tls-ingress" else "key agreement"
    if asset.primitive == "signature":
        if asset.context == "tls-ingress":
            return "certificate"
        return "token signing" if asset.context == "auth-signing" else "signature"
    if asset.primitive == "pke":
        return "data at rest" if asset.context in {"data-at-rest", "long-lived"} else "RSA key, use not visible"
    return asset.primitive or "unspecified"


def nist_status(asset: Asset) -> str:
    if asset.classification == "quantum-vulnerable":
        return "NIST: deprecated after 2030, disallowed after 2035, any approved size"
    if asset.classification == "pqc-ready":
        return "FIPS name matched; this scan did not validate a module"
    if asset.classification == "weakened":
        return "classical defect on a separate schedule"
    return asset.classification


def policy_note(asset: Asset) -> str:
    """Canadian size step, only when this scan can see the parameter."""
    if asset.classification != "quantum-vulnerable":
        return ""
    if asset.canonical in {"RSA", "DH"}:
        size = asset.key_size
        if size is None and asset.parameter_set.isdigit():
            size = int(asset.parameter_set)
        name = asset.canonical
        tail = " The quantum class does not change with size."
        if size is None:
            floor = "RSA floor is 3072 bits, and this scan cannot check it." if name == "RSA" else "finite-field floor is 3072 bits."
            return f"Parameter set not visible. ITSP.40.111's end-of-2030 {floor}{tail}"
        if size < 3072:
            return (
                f"Parameter set {name}-{size}. ITSP.40.111 raises the recommended floor to at least 3072 bits "
                f"by the end of 2030.{tail}"
            )
        subject = "Classical-only RSA" if name == "RSA" else "Classical-only use"
        return (
            f"Parameter set {name}-{size}. That meets the ITSP.40.111 end-of-2030 size step. "
            f"{subject} is still phased out by the end of 2035.{tail}"
        )
    if asset.canonical == "DSA":
        return "ITSP.40.111 phases DSA out by the end of 2030. The quantum class does not change with size."
    if asset.canonical in {"ECDSA", "ECDH"}:
        label = asset.curve or asset.parameter_set
        tail = " The quantum class does not change with the curve."
        if not label:
            return f"Parameter set not visible. ITSP.40.111 drops P-224 and binary curves by the end of 2030.{tail}"
        folded = label.lower().replace("-", "").replace("_", "")
        if "224" in folded or "192" in folded or "160" in folded or folded.startswith("sect"):
            return f"Parameter set {label}. ITSP.40.111 drops P-224 and binary curves by the end of 2030.{tail}"
        if folded in {"secp256r1", "secp384r1", "secp521r1"}:
            return (
                f"Parameter set {label}. ITSP.40.111 keeps P-256, P-384, and P-521 until the classical-only "
                f"phase-out at the end of 2035.{tail}"
            )
        return (
            f"Parameter set {label}. That curve is not on the ITSP.40.111 list, which names P-256, P-384, "
            f"and P-521.{tail}"
        )
    if asset.canonical in {"EdDSA", "X25519", "X448"}:
        named = asset.parameter_set or asset.curve or asset.canonical
        return (
            f"Parameter set {named}. ITSP.40.111 still recommends Edwards25519, Edwards448, X25519, and X448, "
            "and phases out use without a post-quantum scheme by the end of 2035."
        )
    return "Parameter set not visible."


@dataclass
class Ticket:
    """One line an engineer can paste into a tracker, and the facts under it."""

    title: str
    places: list[str]
    facts: list[str]
    action: str
    assets: list[Asset]

    @property
    def lines(self) -> list[str]:
        found = []
        if len(self.places) > 1:
            shown = ", ".join(self.places[:4])
            more = f" (+{len(self.places) - 4} more)" if len(self.places) > 4 else ""
            found.append(f"Places: {shown}{more}")
        found.extend(self.facts)
        found.append(f"Next: {self.action}")
        return found


def _ticket_pool(result: ScanResult) -> list[Asset]:
    return [asset for asset in result.assets if _is_new(asset)]


def _is_new(asset: Asset) -> bool:
    return (
        asset.classification == "quantum-vulnerable"
        and not asset.suppressed
        and not asset.acknowledged
        and not asset.outside_baseline
        and not is_fixture(asset)
    )


def ticket_groups(result: ScanResult) -> list[list[Asset]]:
    buckets: dict[tuple[str, str, str, str, str], list[Asset]] = {}
    for asset in _ticket_pool(result):
        key = (asset.component or "unassigned", work_type(asset), past_2031(asset), asset.canonical, asset.primitive)
        buckets.setdefault(key, []).append(asset)
    groups = list(buckets.values())
    for items in groups:
        items.sort(key=_where)
    order = {"yes": 0, "question": 1, "unknown": 2, "n/a": 3}
    groups.sort(key=lambda items: (order[past_2031(items[0])], items[0].component, work_type(items[0]), _where(items[0])))
    return groups


def tickets(result: ScanResult) -> list[Ticket]:
    return [_ticket(items, result) for items in ticket_groups(result)]


def _ticket(items: list[Asset], result: ScanResult) -> Ticket:
    asset = items[0]
    places = _places(items)
    more = f" (+{len(places) - 1} more)" if len(places) > 1 else ""
    if asset.location_kind == "host":
        # The component already is the listener, so the place is not repeated.
        title = f"{asset.component}: {asset.canonical} · {work_type(asset)}"
    else:
        title = f"{asset.component or 'unassigned'}: {asset.canonical} at {places[0]}{more} · {work_type(asset)}"
    facts = [
        f"Confidentiality past end of 2031: {_PAST_2031_TEXT[past_2031(asset)]}.",
        f"{nist_status(asset)}.",
    ]
    facts.extend(_SENTENCE.split(policy_note(asset)))
    for note in sorted({item.baseline_note for item in items if item.baseline_note}):
        facts.append(note)
    for note in sorted({item.classical_note for item in items if item.classical_note}):
        facts.append(note)
    if asset.asset_type == "certificate":
        expiry = sorted({item.not_valid_after[:10] for item in items if item.not_valid_after})
        if expiry:
            facts.append(f"Certificate not valid after {expiry[0]}.")
    action = recommended_action(asset)
    hybrid_hosts = _hybrid_hosts(result) if result.mode == "tls" else {}
    offered = all(item.hybrid_offered or item.location_label in hybrid_hosts for item in items)
    if offered and asset.primitive == "key-agree":
        action = (
            "A hybrid group is already offered here. The classical group stays for peers without it. "
            "Completion under ITSM.40.001 means disabling, isolating, or tunnelling it."
        )
    return Ticket(title=title, places=places, facts=[fact for fact in facts if fact], action=action, assets=items)


def _places(items: list[Asset]) -> list[str]:
    places: list[str] = []
    for item in items:
        if item.location_kind != "file" or not item.occurrences:
            places.append(_where(item))
            continue
        for occurrence in item.occurrences:
            place = f"{occurrence.path}:{occurrence.line}" if occurrence.line else occurrence.path
            if place not in places:
                places.append(place)
    return places


def _hybrid_hosts(result: ScanResult) -> dict[str, list[str]]:
    hosts: dict[str, list[str]] = {}
    for asset in result.assets:
        if (
            asset.location_kind == "host"
            and asset.classification == "pqc-ready"
            and asset.primitive in {"combiner", "kem"}
        ):
            hosts.setdefault(asset.location_label, []).append(asset.canonical)
    return hosts


def listener_lines(result: ScanResult) -> list[str]:
    """One sentence per scanned listener: is a post-quantum group offered, and what else."""
    hosts: dict[str, list[Asset]] = defaultdict(list)
    for asset in result.assets:
        if asset.location_kind == "host":
            hosts[asset.location_label].append(asset)
    hybrid = _hybrid_hosts(result)
    lines = []
    for host in sorted(hosts):
        items = hosts[host]
        classical = sorted(
            {
                item.curve or item.parameter_set or item.canonical
                for item in items
                if item.classification == "quantum-vulnerable" and item.detail == "group"
            }
        )
        if host in hybrid:
            head = f"{host} offers a post-quantum group: {', '.join(sorted(set(hybrid[host])))}."
        else:
            head = f"{host} offered no ML-KEM group."
        tail = f" Classical groups still offered: {', '.join(classical)}." if classical else ""
        certificates = sorted(
            {
                f"{item.canonical}{'-' + str(item.key_size) if item.key_size else ''}"
                for item in items
                if item.detail == "certificate key"
            }
        )
        cert = f" Certificate key: {', '.join(certificates)}." if certificates else ""
        lines.append(head + tail + cert)
    return lines


def _schedule_sentence(asset: Asset) -> str:
    if asset.outside_baseline:
        return asset.baseline_note
    if not asset.acknowledged:
        note = f"{asset.baseline_note} " if asset.baseline_note else ""
        return note + recommended_action(asset)
    reason = asset.acknowledge_reason.strip()
    if reason:
        return f"Already in the baseline ({reason})."
    return "Already in the baseline."


def _suggestions_label(suggestions_dir: str | None) -> str:
    if not suggestions_dir:
        return "suggestions.md"
    return suggestions_dir.replace("\\", "/").rstrip("/") + "/suggestions.md"


def _no_tickets(counts: dict[str, int], mode: str = "source") -> str:
    if mode == "tls":
        return "No quantum-vulnerable fact was observed on a listener."
    if counts["quantum-known"]:
        return "No new quantum-vulnerable findings. The baseline still names the ones already accepted."
    return "No new quantum-vulnerable findings outside test fixtures."


def _closing(result: ScanResult, counts: dict[str, int]) -> str:
    if result.mode == "tls":
        return ""
    if result.baseline_present and counts["quantum-new"] == 0:
        return _GREEN
    if counts["quantum-new"] and not result.baseline_present:
        return _NEXT
    return ""


def _coverage_lines(result: ScanResult) -> list[str]:
    coverage = result.coverage
    if coverage is None:
        return []
    lines = []
    read = [f"{name} {count}" for name, count in coverage.languages.items()]
    extra = []
    if coverage.configs:
        extra.append(f"{coverage.configs} TLS config file(s)")
    if coverage.key_files:
        extra.append(f"{coverage.key_files} key or certificate file(s)")
    if read or extra:
        lines.append("Read: " + "; ".join(part for part in (", ".join(read), ", ".join(extra)) if part) + ".")
    else:
        lines.append("Read: no file in a language, config format, or key format this scan knows.")
    if coverage.uncovered:
        named = ", ".join(f"{name} {count} file(s)" for name, count in coverage.uncovered.items())
        lines.append(f"No rules for: {named}. A clean result says nothing about them.")
    if coverage.oversized:
        lines.append(f"{coverage.oversized} file(s) over 1 MB were not read.")
    if coverage.skipped_dirs:
        shown = ", ".join(f"{name}/" for name in coverage.skipped_dirs[:5])
        more = f" (+{len(coverage.skipped_dirs) - 5} more)" if len(coverage.skipped_dirs) > 5 else ""
        lines.append(f"Not read, as dependencies or build output: {shown}{more}.")
    return lines


def _baseline_lines(result: ScanResult) -> list[str]:
    lines = []
    if result.stale_baseline:
        shown = "; ".join(result.stale_baseline[:5])
        more = f" (+{len(result.stale_baseline) - 5} more)" if len(result.stale_baseline) > 5 else ""
        lines.append(f"{len(result.stale_baseline)} baseline entry(ies) match nothing in this scan: {shown}{more}.")
        lines.append("They were migrated, moved, or renamed. Run pqcscan baseline write to drop them.")
    outside = [asset for asset in result.assets if asset.outside_baseline and not is_fixture(asset)]
    if outside:
        shown = "; ".join(f"{asset.canonical} at {_where(asset)}" for asset in outside[:5])
        more = f" (+{len(outside) - 5} more)" if len(outside) > 5 else ""
        lines.append(f"Outside the baseline's view, listed and not failed: {shown}{more}.")
    return lines


def terminal_report(result: ScanResult, *, suggestions_dir: str | None = None) -> str:
    counts = _tally(result)
    lines = [f"PQC Scan {__version__}  {result.root_name}", _DISCLAIMER, ""]
    rows = _count_rows(result, counts)
    width = max(len(label) for label, _value, _note in rows)
    digits = max(len(str(value)) for _label, value, _note in rows)
    for label, value, note in rows:
        lines.append(f"  {label:<{width}}  {value:>{digits}}  {note}".rstrip())
    if result.mode == "tls":
        lines.append("")
        lines.append("Listeners")
        hosts = listener_lines(result)
        lines.extend(f"  {line}" for line in hosts)
        if not hosts:
            lines.append("  No listener answered.")
        if result.require_hybrid and result.exit_code == 1:
            lines.append("  --require-hybrid fails this run: a scanned listener offered no ML-KEM group.")
    lines.append("")
    lines.append("Tickets")
    found = tickets(result)
    if not found:
        lines.append(f"  {_no_tickets(counts, result.mode)}")
    for number, ticket in enumerate(found[:_TICKET_CAP], start=1):
        lines.append(f"  {number}. {ticket.title}")
        lines.extend(f"     {line}" for line in ticket.lines)
    if len(found) > _TICKET_CAP:
        lines.append(f"  … {len(found) - _TICKET_CAP} more groups in report.html")
    closing = _closing(result, counts)
    if closing:
        lines.append("")
        lines.append(closing)
    for heading, block in (("Coverage", _coverage_lines(result)), ("Baseline", _baseline_lines(result))):
        if block:
            lines.append("")
            lines.append(heading)
            lines.extend(f"  {line}" for line in block)
    lines.append("")
    lines.append("Detectors")
    for status in result.statuses:
        lines.append(f"  {status.name:<8} {status.state:<8} {status.finding_count:>5}  {status.detail}")
    suppressed_rows = _suppressed_rows(result)
    if suppressed_rows:
        lines.append("")
        lines.append("Suppressed")
        for row in suppressed_rows:
            lines.append(f"  {row}")
    if result.warnings:
        lines.append("")
        lines.append("Warnings")
        for warning in result.warnings:
            lines.append(f"  {warning}")
    if result.suggestions:
        lines.append("")
        label = _suggestions_label(suggestions_dir)
        lines.append(f"Drafts, labeled suggested, verify before merging, are in {label}.")
    lines.append("")
    return "\n".join(lines)


def markdown_report(result: ScanResult) -> str:
    counts = _tally(result)
    parts = [f"# PQC Scan {__version__}", "", f"Project `{result.root_name}`.", "", _DISCLAIMER, "", "## Counts", ""]
    for label, value, note in _count_rows(result, counts):
        parts.append(f"- {label}: {value}" + (f" ({note})" if note else ""))
    parts.append("")
    if result.mode == "tls":
        parts.extend(["## Listeners", ""])
        parts.extend(f"- {line}" for line in listener_lines(result))
        parts.append("")
    parts.extend(["## Tickets", ""])
    found = tickets(result)
    if not found:
        parts.extend([_no_tickets(counts, result.mode), ""])
    for number, ticket in enumerate(found[:_TICKET_CAP], start=1):
        parts.append(f"{number}. **{ticket.title}**")
        parts.extend(f"   - {line}" for line in ticket.lines)
    if len(found) > _TICKET_CAP:
        parts.extend(["", f"{len(found) - _TICKET_CAP} more groups are in the HTML report."])
    parts.append("")
    closing = _closing(result, counts)
    if closing:
        parts.extend([_NEXT_MD if closing == _NEXT else closing, ""])
    outside = [asset for asset in result.assets if asset.outside_baseline]
    if outside:
        parts.extend(["## Outside the baseline's view", ""])
        parts.extend(f"- `{_where(asset)}` {asset.canonical} ({asset.primitive}). {asset.baseline_note}" for asset in outside)
        parts.append("")
    omitted = _fixture_lines(result)
    if omitted:
        parts.extend(["## Fixtures omitted from tickets", ""])
        parts.extend(f"- {row}" for row in omitted)
        parts.append("")
    parts.extend(["## Where the work sits", ""])
    groups = migration_groups(result.assets)
    if not groups:
        parts.extend(["Nothing to schedule.", ""])
    for name, items, _effort in groups:
        parts.extend([f"### {name or 'unassigned'}", ""])
        for asset in items:
            parts.append(f"- `{_where(asset)}` {asset.canonical} ({asset.primitive}). {_schedule_sentence(asset)}")
        parts.append("")
    suppressed_rows = _suppressed_rows(result)
    if suppressed_rows:
        parts.extend(["## Suppressed", ""])
        parts.extend(f"- {row}" for row in suppressed_rows)
        parts.append("")
    ready = [asset for asset in result.assets if asset.classification == "pqc-ready" and not asset.suppressed]
    if ready:
        parts.extend(["## PQC-ready", ""])
        parts.extend(f"- `{_where(asset)}` {asset.canonical}" for asset in ready)
        parts.append("")
    weakened = _weakened(result)
    if weakened:
        parts.extend(["## Classical defects", "", "Off the ticket list and off the post-quantum gate.", ""])
        parts.extend(f"- `{_where(asset)}` {asset.canonical} ({asset.primitive})" for asset in weakened)
        parts.append("")
    for heading, block in (("Coverage", _coverage_lines(result)), ("Baseline", _baseline_lines(result))):
        if block:
            parts.extend([f"## {heading}", ""])
            parts.extend(f"- {line}" for line in block)
            parts.append("")
    if result.explanations:
        parts.extend(
            [
                "## Explanations",
                "",
                "Each note is labeled suggested, verify before merging. The model is not the source of truth.",
                "",
            ]
        )
        for bom_ref, text in sorted(result.explanations.items()):
            parts.extend([f"### {bom_ref}", "", text, ""])
    parts.extend(["## Detectors", ""])
    for status in result.statuses:
        parts.append(f"- **{status.name}** ({status.state}, {status.finding_count}): {status.detail}")
    parts.append("")
    if result.warnings:
        parts.extend(["## Warnings", ""])
        parts.extend(f"- {warning}" for warning in result.warnings)
        parts.append("")
    parts.extend(["Classification follows `docs/rules.md`. Detection did not use a model.", ""])
    return "\n".join(parts)


def comment_report(result: ScanResult) -> str:
    """The pull-request comment: counts, at most five tickets, and where the rest is."""
    counts = _tally(result)
    new = counts["quantum-new"]
    if new:
        headline = f"{new} new quantum-vulnerable finding{'s' if new != 1 else ''}"
    elif result.baseline_present:
        headline = "no new quantum-vulnerable use"
    elif result.mode == "tls":
        headline = "no quantum-vulnerable fact on a listener"
    else:
        headline = "no quantum-vulnerable finding outside test fixtures"
    parts = [f"### PQC Scan {__version__}: {headline}", "", _DISCLAIMER, ""]
    parts.append("| " + " | ".join(label for label, _value, _note in _count_rows(result, counts)) + " |")
    parts.append("| " + " | ".join("---:" for _row in _count_rows(result, counts)) + " |")
    parts.append("| " + " | ".join(str(value) for _label, value, _note in _count_rows(result, counts)) + " |")
    parts.append("")
    found = tickets(result)
    for number, ticket in enumerate(found[:_TICKET_CAP], start=1):
        parts.append(f"{number}. **{_md(ticket.title)}**")
        parts.extend(f"   - {_md(line)}" for line in ticket.lines)
    if len(found) > _TICKET_CAP:
        parts.extend(["", f"{len(found) - _TICKET_CAP} more groups are in `report.html`, in the `pqcscan-report` artifact."])
    if found:
        parts.append("")
    closing = _closing(result, counts)
    if closing == _GREEN:
        parts.extend([closing, ""])
    elif closing:
        parts.extend(
            [
                "No baseline file yet, so nothing fails. Run "
                '`pqcscan baseline write . --reason "why these stay for now"` and commit `.pqcscan-baseline.json`.',
                "",
            ]
        )
    notes = _coverage_lines(result)[1:] + _baseline_lines(result)[:1] + result.warnings[:5]
    if notes:
        parts.extend(["<details><summary>Notes</summary>", ""])
        parts.extend(f"- {_md(note)}" for note in notes)
        parts.extend(["", "</details>", ""])
    parts.extend(["The full inventory is `report.html` in the `pqcscan-report` artifact.", ""])
    return "\n".join(parts)


def _md(text: str) -> str:
    """Keep a path or a draft from turning into a mention or an HTML tag in a comment."""
    return text.replace("<", "&lt;").replace(">", "&gt;").replace("@", "@​")


def html_report(result: ScanResult) -> str:
    counts = _tally(result)
    found = tickets(result)

    def esc(value: object) -> str:
        return html.escape(str(value))

    def card(number: int, ticket: Ticket) -> str:
        asset = ticket.assets[0]
        flag = past_2031(asset)
        chips = (
            f'<span class="chip chip-{esc(flag.replace("/", ""))}">past 2031: {esc(flag)}</span>'
            f'<span class="chip">{len(ticket.places)} place{"s" if len(ticket.places) != 1 else ""}</span>'
            f'<span class="chip">{esc(", ".join(sorted({source for item in ticket.assets for source in item.sources})))}</span>'
        )
        facts = "".join(f"<li>{esc(fact)}</li>" for fact in ticket.facts)
        places = ""
        if len(ticket.places) > 1:
            listed = "".join(f"<li><code>{esc(place)}</code></li>" for place in ticket.places)
            places = f"<details><summary>{len(ticket.places)} places</summary><ul>{listed}</ul></details>"
        return (
            f'<article class="ticket"><h3><span class="num">{number}.</span> {esc(ticket.title)}</h3>'
            f'<p class="chips">{chips}</p><ul class="facts">{facts}</ul>{places}'
            f'<p class="next"><strong>Next.</strong> {esc(ticket.action)}</p></article>'
        )

    numbered = list(enumerate(found, start=1))
    confidentiality = [(n, t) for n, t in numbered if past_2031(t.assets[0]) == "yes"]
    signatures = [(n, t) for n, t in numbered if past_2031(t.assets[0]) == "n/a"]
    rest = [(n, t) for n, t in numbered if past_2031(t.assets[0]) in {"question", "unknown"}]

    def section(title: str, chosen: list[tuple[int, Ticket]]) -> str:
        if not chosen:
            return ""
        return f"<h2>{esc(title)}</h2>" + "".join(card(number, ticket) for number, ticket in chosen)

    sections = (
        section("Confidentiality past the end of 2031", confidentiality)
        + section("Signatures and certificates", signatures)
        + section("Other new findings", rest)
    )
    if not sections:
        sections = f"<h2>Tickets</h2><p>{esc(_no_tickets(counts, result.mode))}</p>"

    notes = []
    if result.mode != "tls" and not result.baseline_present and counts["quantum-new"]:
        notes.append(
            "No baseline file. These quantum-vulnerable findings are reported and will not fail CI "
            "until <code>.pqcscan-baseline.json</code> is committed. Findings that appear after that do fail."
        )
    if result.mode != "tls" and result.baseline_present and counts["quantum-new"] == 0:
        notes.append(esc(_GREEN))
    notes.extend(esc(line) for line in _baseline_lines(result)[:1])
    note_block = "".join(f'<p class="note">{note}</p>' for note in notes)

    listeners = ""
    if result.mode == "tls":
        rows = "".join(f"<li>{esc(line)}</li>" for line in listener_lines(result)) or "<li>No listener answered.</li>"
        listeners = f"<h2>Listeners</h2><ul>{rows}</ul>"

    outside = [asset for asset in result.assets if asset.outside_baseline]
    outside_block = ""
    if outside:
        rows = "".join(
            f"<li><code>{esc(_where(asset))}</code> {esc(asset.canonical)} ({esc(asset.primitive)}). "
            f"{esc(asset.baseline_note)}</li>"
            for asset in outside
        )
        outside_block = f"<h2>Outside the baseline's view</h2><ul>{rows}</ul>"

    plan = []
    for name, items, _effort in migration_groups(result.assets):
        body = "".join(
            f"<tr><td><code>{esc(_where(asset))}</code></td><td>{esc(asset.canonical)}</td>"
            f"<td>{esc(work_type(asset))}</td><td>{esc(_schedule_sentence(asset))}</td></tr>"
            for asset in items
        )
        plan.append(
            f'<section class="group"><h3>{esc(name or "unassigned")}</h3>'
            f"<table><thead><tr><th>Place</th><th>Algorithm</th><th>Work</th><th>Status</th></tr></thead>"
            f"<tbody>{body}</tbody></table></section>"
        )

    def listing(summary: str, rows: list[str]) -> str:
        if not rows:
            return ""
        items = "".join(f"<li>{esc(row)}</li>" for row in rows)
        return f"<details><summary>{esc(summary)} ({len(rows)})</summary><ul>{items}</ul></details>"

    quiet = (
        listing("Test fixtures omitted from tickets", _fixture_lines(result))
        + listing(
            "Classical defects, off the ticket list and off the post-quantum gate",
            [f"{_where(asset)} {asset.canonical} ({asset.primitive})" for asset in _weakened(result)],
        )
        + listing(
            "PQC-ready",
            [
                f"{_where(asset)} {asset.canonical}"
                for asset in result.assets
                if asset.classification == "pqc-ready" and not asset.suppressed
            ],
        )
        + listing("Suppressed with a reason", _suppressed_rows(result))
    )
    inventory = "".join(
        f"<tr><td><code>{esc(_where(asset))}</code></td><td>{esc(asset.canonical)}</td>"
        f"<td>{esc(asset.primitive)}</td>"
        f'<td><span class="class class-{esc(asset.classification)}">{esc(asset.classification)}</span></td>'
        f"<td>{esc(_state(asset))}</td><td>{esc(', '.join(asset.sources))}</td></tr>"
        for asset in sorted(result.assets, key=lambda asset: (_CLASS_ORDER.get(asset.classification, 9), _where(asset)))
    )
    inventory_block = (
        f"<details><summary>Full inventory ({len(result.assets)})</summary>"
        "<table><thead><tr><th>Place</th><th>Algorithm</th><th>Primitive</th><th>Class</th><th>State</th>"
        f"<th>Seen by</th></tr></thead><tbody>{inventory}</tbody></table></details>"
        if result.assets
        else ""
    )
    coverage = "".join(f"<li>{esc(line)}</li>" for line in _coverage_lines(result))
    detectors = "".join(
        f"<tr><td><strong>{esc(status.name)}</strong></td><td>{esc(status.state)}</td>"
        f'<td class="n">{status.finding_count}</td><td>{esc(status.detail)}</td></tr>'
        for status in result.statuses
    )
    warnings = "".join(f"<li>{esc(warning)}</li>" for warning in result.warnings)
    cards = "".join(
        f'<div class="card"><b>{value}</b><span>{esc(label)}</span></div>'
        for label, value, _note in _count_rows(result, counts)
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQC Scan {esc(result.root_name)}</title>
<style>
:root {{ color-scheme: light dark; --paper: #f3efe6; --panel: #fffdf8; --ink: #1c1917; --quiet: #57534e; --line: #d6d3d1; --soft: #e7e5e4; --note: #ffedd5; --note-line: #fdba74; --accent: #9a3412; --good: #166534; }}
@media (prefers-color-scheme: dark) {{ :root {{ --paper: #1c1917; --panel: #292524; --ink: #f5f5f4; --quiet: #a8a29e; --line: #44403c; --soft: #3a3532; --note: #431407; --note-line: #9a3412; --accent: #fdba74; --good: #86efac; }} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--paper); color: var(--ink); font: 15px/1.5 "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, serif; }}
main {{ max-width: 1080px; margin: 0 auto; padding: 32px 24px 64px; }}
header {{ display: flex; justify-content: space-between; gap: 24px; align-items: flex-end; border-bottom: 2px solid var(--ink); padding-bottom: 16px; }}
header > p {{ max-width: 46ch; }}
h1 {{ font-size: 28px; letter-spacing: -0.03em; margin: 0; }}
h2 {{ font-size: 19px; margin: 36px 0 10px; }}
h3 {{ font-size: 16px; margin: 0 0 6px; overflow-wrap: anywhere; }}
.meta {{ margin: 4px 0 0; color: var(--quiet); font-size: 13px; }}
.counts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-top: 20px; }}
.card, .ticket, .group {{ background: var(--panel); border: 1px solid var(--line); }}
.card {{ padding: 12px 14px; }}
.card b {{ display: block; font-size: 28px; font-variant-numeric: tabular-nums; letter-spacing: -0.04em; }}
.card span {{ color: var(--quiet); font-size: 13px; }}
.ticket {{ padding: 14px 18px; margin: 10px 0; border-left: 4px solid var(--accent); }}
.ticket .num {{ color: var(--quiet); font-variant-numeric: tabular-nums; }}
.chips {{ margin: 0 0 8px; }}
.chip {{ display: inline-block; margin: 0 6px 4px 0; padding: 1px 8px; border: 1px solid var(--line); border-radius: 999px; font-size: 12px; color: var(--quiet); }}
.chip-yes {{ border-color: var(--accent); color: var(--accent); }}
.facts {{ margin: 0 0 8px; padding-left: 20px; }}
.next {{ margin: 8px 0 0; }}
.group {{ padding: 12px 16px; margin: 10px 0; overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--soft); vertical-align: top; font-size: 14px; }}
th {{ font-size: 12px; letter-spacing: 0.04em; text-transform: uppercase; color: var(--quiet); }}
th:first-child, td:first-child {{ width: 34%; }}
td.n {{ font-variant-numeric: tabular-nums; text-align: right; }}
code {{ font-family: "IBM Plex Mono", "Source Code Pro", ui-monospace, monospace; font-size: 12px; overflow-wrap: anywhere; }}
.class {{ font-size: 12px; white-space: nowrap; }}
.class-quantum-vulnerable {{ color: var(--accent); font-weight: 600; }}
.class-pqc-ready {{ color: var(--good); font-weight: 600; }}
.note {{ background: var(--note); border: 1px solid var(--note-line); padding: 10px 12px; }}
details {{ background: var(--panel); border: 1px solid var(--line); padding: 8px 14px; margin: 10px 0; overflow-x: auto; }}
.ticket details {{ border: 0; padding: 0; margin: 0 0 8px; }}
summary {{ cursor: pointer; }}
footer {{ margin-top: 28px; color: var(--quiet); font-size: 13px; }}
@media (max-width: 800px) {{ header {{ display: block; }} }}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>PQC Scan</h1>
    <p class="meta">{esc(result.root_name)} · version {__version__} · CycloneDX 1.6</p>
  </div>
  <p class="meta">{esc(_DISCLAIMER)}</p>
</header>
<section class="counts">{cards}</section>
{note_block}
{listeners}
{sections}
{outside_block}
<h2>Where the work sits</h2>
{''.join(plan) if plan else '<p>Nothing to schedule.</p>'}
<h2>Everything else</h2>
{quiet}
{inventory_block}
{"<h2>Coverage</h2><ul>" + coverage + "</ul>" if coverage else ""}
<h2>Detectors</h2>
<div class="group"><table><thead><tr><th>Detector</th><th>State</th><th>Findings</th><th>Detail</th></tr></thead><tbody>{detectors}</tbody></table></div>
{"<h2>Warnings</h2><ul>" + warnings + "</ul>" if warnings else ""}
<footer>Rules and sources are in docs/rules.md. Test fixtures and baselined rows are omitted from SARIF errors.</footer>
</main>
</body>
</html>
"""


_CLASS_ORDER = {"quantum-vulnerable": 0, "weakened": 1, "unspecified": 2, "pqc-ready": 3, "acceptable": 4}


def _state(asset: Asset) -> str:
    if asset.suppressed:
        return f"suppressed: {asset.suppression_reason}"
    if is_fixture(asset):
        return "test tree"
    if asset.classification != "quantum-vulnerable":
        return ""
    if asset.outside_baseline:
        return "outside the baseline's view"
    if asset.acknowledged:
        return "in baseline"
    return "new"


def sarif_report(result: ScanResult) -> str:
    """New quantum-vulnerable findings only, one result per place, so a pull request annotates the added line."""
    rules: dict[str, dict] = {}
    results = []
    for asset in result.assets:
        if not _is_new(asset):
            continue
        rule_id = f"pqcscan/{asset.classification}/{asset.canonical}"
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": asset.canonical,
                "shortDescription": {"text": f"{asset.canonical} is quantum-vulnerable at every approved size"},
                "fullDescription": {"text": asset.rule_source[:400]},
                "help": {
                    "text": (
                        f"{nist_status(asset)}. This alert is an inventory row. It is not a patch. {_DISCLAIMER}"
                    )
                },
                "helpUri": f"{_HOME}/blob/main/docs/rules.md",
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["cryptography", "pqc", asset.classification]},
            },
        )
        for location, fingerprint in _sarif_locations(asset, result.sarif_prefix):
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "error",
                    "message": {
                        "text": (
                            f"{asset.canonical} ({asset.primitive}) at {_where(asset)}. "
                            f"{nist_status(asset)}. Inventory only, not a code change. {_DISCLAIMER}"
                        )
                    },
                    "locations": [location],
                    "partialFingerprints": {"pqcscanAsset/v2": fingerprint},
                    "properties": {
                        "classification": asset.classification,
                        "effort": asset.effort,
                        "riskBand": asset.risk_band,
                        "riskScore": asset.risk_score,
                    },
                }
            )
    document = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqcscan",
                        "version": __version__,
                        "informationUri": _HOME,
                        "rules": [rules[key] for key in sorted(rules)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def migration_groups(assets: list[Asset]) -> list[tuple[str, list[Asset], str]]:
    buckets: dict[str, list[Asset]] = defaultdict(list)
    for asset in assets:
        if asset.suppressed or is_fixture(asset) or asset.classification != "quantum-vulnerable":
            continue
        buckets[asset.component].append(asset)
    groups = []
    for name, items in buckets.items():
        items.sort(key=lambda asset: (-asset.risk_score, asset.canonical, asset.location_label, asset.primitive))
        effort = max(items, key=lambda asset: _EFFORT.get(asset.effort, 0)).effort
        groups.append((name, items, effort))
    groups.sort(key=lambda item: (-max(asset.risk_score for asset in item[1]), item[0]))
    return groups


def _fixture_lines(result: ScanResult) -> list[str]:
    rows = []
    for asset in result.assets:
        if not is_fixture(asset):
            continue
        rows.append(f"{_where(asset)} {asset.canonical}: test tree, kept out of the ticket list")
    return rows


def _weakened(result: ScanResult) -> list[Asset]:
    return [
        asset
        for asset in result.assets
        if asset.classification == "weakened" and not asset.suppressed and not is_fixture(asset)
    ]


def _suppressed_rows(result: ScanResult) -> list[str]:
    rows: list[str] = []
    for asset in result.assets:
        if asset.suppressed:
            rows.append(f"{_where(asset)} {asset.canonical}: {asset.suppression_reason}")
        rows.extend(f"{note} {asset.canonical}" for note in asset.suppressed_notes)
    return rows


def _path(asset: Asset) -> str:
    """The file a finding sits in. Empty for a host or a package."""
    if asset.location_kind != "file":
        return ""
    if asset.occurrences and asset.occurrences[0].path:
        return asset.occurrences[0].path
    return asset.location_label


def _where(asset: Asset) -> str:
    if asset.location_kind == "host":
        return f"{asset.location_label} ({asset.detail})" if asset.detail else asset.location_label
    if asset.occurrences:
        first = asset.occurrences[0]
        if first.line:
            return f"{first.path}:{first.line}"
        if first.path:
            return first.path
    return asset.location_label


def _tally(result: ScanResult) -> dict[str, int]:
    assets = result.assets
    return {
        "quantum-new": sum(1 for asset in assets if _is_new(asset)),
        "quantum-known": sum(
            1
            for asset in assets
            if asset.classification == "quantum-vulnerable" and asset.acknowledged and not is_fixture(asset)
        ),
        "outside": sum(1 for asset in assets if asset.outside_baseline and not is_fixture(asset)),
        "past-2031": sum(
            1 for asset in assets if past_2031(asset) == "yes" and not asset.suppressed and not is_fixture(asset)
        ),
        "fixtures": sum(1 for asset in assets if is_fixture(asset)),
        "omitted": sum(
            1
            for asset in assets
            if is_fixture(asset) or asset.classification in {"acceptable", "unspecified", "pqc-ready"}
        ),
        "pqc-ready": sum(
            1 for asset in assets if asset.classification == "pqc-ready" and not asset.suppressed and not is_fixture(asset)
        ),
        "weakened": len(_weakened(result)),
        "suppressed": len(_suppressed_rows(result)),
    }


def _count_rows(result: ScanResult, counts: dict[str, int]) -> list[tuple[str, int, str]]:
    """Label, value, and the short note the terminal prints beside it."""
    rest = counts["omitted"] - counts["fixtures"]
    rows = [("new quantum-vulnerable", counts["quantum-new"], "")]
    if result.mode != "tls":
        rows.append(("already in the baseline", counts["quantum-known"], ""))
    if counts["outside"]:
        rows.append(("outside the baseline's view", counts["outside"], "listed, does not fail the run"))
    rows.append(
        (
            "confidentiality past end of 2031",
            counts["past-2031"],
            "comparison with ITSM.40.001 high-priority completion for federal systems, not a due date",
        )
    )
    if result.mode == "tls":
        rows.append(("PQC-ready", counts["pqc-ready"], ""))
    else:
        rows.append(
            (
                "omitted from tickets",
                counts["omitted"],
                f"{counts['fixtures']} in test trees, {rest} symmetric, PQC-ready, or unspecified",
            )
        )
    rows.append(("classical defects off the ticket list", counts["weakened"], ""))
    return rows


def _count_lines(result: ScanResult) -> list[str]:
    return [f"{label}: {value}" for label, value, _note in _count_rows(result, _tally(result))]


def _sarif_locations(asset: Asset, prefix: str) -> list[tuple[dict, str]]:
    """One location per place, each with a fingerprint built from the asset and the line's text.

    The line number is not in the fingerprint, so an edit above the call does not
    close one alert and open another. Two identical lines in one file are told
    apart by their order.
    """
    if asset.location_kind == "file":
        places: list[tuple[dict, str]] = []
        seen: set[tuple[str, int]] = set()
        repeats: dict[str, int] = {}
        for occurrence in sorted(asset.occurrences, key=lambda item: (item.path, item.line or 0)):
            if not occurrence.path:
                continue
            marker = (occurrence.path, occurrence.line or 1)
            if marker in seen:
                continue
            seen.add(marker)
            text = " ".join(occurrence.snippet.split())
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            count = repeats.get(digest, 0)
            repeats[digest] = count + 1
            location = {
                "physicalLocation": {
                    "artifactLocation": {"uri": prefix + occurrence.path.replace("\\", "/")},
                    "region": {"startLine": occurrence.line or 1},
                }
            }
            places.append((location, f"{asset.bom_ref}:{digest}:{count}"))
        if places:
            return places
    location = {
        "logicalLocations": [
            {
                "name": asset.location_label,
                "kind": "namespace" if asset.location_kind == "host" else "package",
            }
        ]
    }
    return [(location, asset.bom_ref)]
