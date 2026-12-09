"""Terminal, Markdown, HTML, and SARIF reports. All of them are pure functions of the scan result."""

from __future__ import annotations

import html
import json
from collections import defaultdict

from pqcscan import __version__
from pqcscan.model import Asset, ScanResult
from pqcscan.rank import recommended_action

_EFFORT = {"S": 1, "M": 2, "L": 3}
_FIXTURE_DIRS = {"tests", "testdata", "fixtures", "vectors", "test"}
_DISCLAIMER = (
    "This is an inventory from a rule table. It is not a result under NIST IR 8547, "
    "FIPS 203, FIPS 204, FIPS 205, CCCS ITSM.40.001, or ITSP.40.111."
)


def is_fixture(asset: Asset) -> bool:
    path = _where(asset).split(":", 1)[0].replace("\\", "/")
    return bool({part.lower() for part in path.split("/")} & _FIXTURE_DIRS)


def past_2031(asset: Asset) -> str:
    """yes, question, or unknown. Unknown stays unknown."""
    if asset.context == "tls-ingress" and asset.primitive in {"key-agree", "kem", "combiner"}:
        return "yes"
    path = _where(asset).lower()
    if any(word in path for word in ("backup", "archive", "retention")):
        return "question"
    return "unknown"


def work_type(asset: Asset) -> str:
    if asset.location_kind == "package":
        if asset.location_label.startswith("pkg:"):
            return "dependency"
        return "name only, no source line"
    if asset.primitive in {"key-agree", "kem", "combiner"}:
        return "TLS key agreement"
    if asset.asset_type == "certificate" or (asset.primitive == "signature" and asset.context == "tls-ingress"):
        return "certificate signature"
    if asset.context == "auth-signing" or asset.primitive == "signature":
        return "token signing"
    if asset.primitive == "pke":
        return "data at rest"
    return asset.primitive or "unspecified"


def nist_status(asset: Asset) -> str:
    if asset.classification == "quantum-vulnerable":
        return "NIST: deprecated after 2030, disallowed after 2035, any approved size"
    if asset.classification == "pqc-ready":
        return "FIPS name matched; this scan did not validate a module"
    if asset.classification == "weakened":
        return "classical defect on a separate schedule"
    return asset.classification


def _ticket_pool(result: ScanResult) -> list[Asset]:
    return [
        asset
        for asset in result.assets
        if asset.classification == "quantum-vulnerable" and not asset.suppressed and not is_fixture(asset) and not asset.acknowledged
    ]


def ticket_groups(result: ScanResult) -> list[list[Asset]]:
    buckets: dict[tuple[str, str, str, str, str], list[Asset]] = {}
    for asset in _ticket_pool(result):
        key = (asset.component or "unassigned", work_type(asset), past_2031(asset), asset.canonical, asset.primitive)
        buckets.setdefault(key, []).append(asset)
    groups = list(buckets.values())
    for items in groups:
        items.sort(key=_where)
    order = {"yes": 0, "question": 1, "unknown": 2}
    groups.sort(key=lambda items: (order[past_2031(items[0])], items[0].component, work_type(items[0]), _where(items[0])))
    return groups


def policy_note(asset: Asset) -> str:
    """Canadian size step, only when this scan can see the parameter."""
    if asset.classification != "quantum-vulnerable":
        return ""
    size = asset.key_size
    if asset.canonical == "RSA":
        if size is None:
            return (
                "Parameter set not visible. ITSP.40.111's end-of-2030 RSA floor is 3072 bits, "
                "and this scan cannot check it. The quantum class does not change with size."
            )
        if size < 3072:
            return (
                f"Parameter set RSA-{size}. ITSP.40.111 raises the recommended floor to at least 3072 bits "
                "by the end of 2030. The quantum class does not change with size."
            )
        return (
            f"Parameter set RSA-{size}. That meets the ITSP.40.111 end-of-2030 size step. "
            "Classical-only RSA is still phased out by the end of 2035. The quantum class does not change with size."
        )
    if asset.canonical == "DH":
        if size is None:
            return (
                "Parameter set not visible. ITSP.40.111's end-of-2030 finite-field floor is 3072 bits. "
                "The quantum class does not change with size."
            )
        if size < 3072:
            return (
                f"Parameter set DH-{size}. ITSP.40.111 raises the recommended floor to at least 3072 bits "
                "by the end of 2030. The quantum class does not change with size."
            )
        return (
            f"Parameter set DH-{size}. That meets the ITSP.40.111 end-of-2030 size step. "
            "Classical-only use is still phased out by the end of 2035."
        )
    if asset.canonical == "DSA":
        return "ITSP.40.111 phases DSA out by the end of 2030. The quantum class does not change with size."
    if asset.canonical in {"ECDSA", "ECDH"}:
        label = asset.curve or asset.parameter_set
        if not label:
            return (
                "Parameter set not visible. ITSP.40.111 drops P-224 and binary curves by the end of 2030. "
                "The quantum class does not change with the curve."
            )
        folded = label.lower().replace("-", "").replace("_", "")
        if "224" in folded or "sect" in folded:
            return (
                f"Parameter set {label}. ITSP.40.111 drops P-224 and binary curves by the end of 2030. "
                "The quantum class does not change with the curve."
            )
        return (
            f"Parameter set {label}. ITSP.40.111 keeps P-256, P-384, and P-521 until the classical-only "
            "phase-out at the end of 2035. The quantum class does not change with the curve."
        )
    if asset.canonical in {"EdDSA", "X25519"}:
        named = asset.parameter_set or asset.curve or asset.canonical
        return (
            f"Parameter set {named}. ITSP.40.111 still recommends Edwards25519, Edwards448, X25519, and X448, "
            "and phases out use without a post-quantum scheme by the end of 2035."
        )
    return "Parameter set not visible."


def group_title(items: list[Asset]) -> str:
    asset = items[0]
    shown = ", ".join(_where(item) for item in items[:3])
    extra = f" (+{len(items) - 3} more)" if len(items) > 3 else ""
    return (
        f"{asset.component or 'unassigned'}: {asset.canonical} {asset.primitive} at {shown}{extra} "
        f"({work_type(asset)}, new, confidentiality past end of 2031: {past_2031(asset)}). "
        f"{nist_status(asset)}. {policy_note(asset)} {recommended_action(asset)}"
    )


def terminal_report(result: ScanResult) -> str:
    counts = _tally(result)
    lines = [
        f"PQC Scan {__version__}  {result.root_name}",
        "Classes come from a rule table.",
        _DISCLAIMER,
        "",
        f"new quantum-vulnerable: {counts['quantum-new']}",
        f"already in the baseline: {counts['quantum-known']}",
        f"confidentiality past end of 2031: {counts['past-2031']} "
        "(comparison with ITSM.40.001 high-priority completion for federal systems, not a due date)",
        f"omitted from tickets: {counts['omitted']} test fixtures, PEM files under test trees, and symmetric noise",
        f"classical defects kept off the ticket list: {counts['weakened']}",
        "",
        "Tickets",
    ]
    groups = ticket_groups(result)
    if not groups:
        if counts["quantum-known"]:
            lines.append("  No new quantum-vulnerable findings. The baseline still names the ones already accepted.")
        else:
            lines.append("  No new quantum-vulnerable findings outside test fixtures.")
    for items in groups[:5]:
        lines.append(f"  {group_title(items)}")
    if len(groups) > 5:
        lines.append(f"  … {len(groups) - 5} more groups in report.html")
    if result.baseline_present and counts["quantum-new"] == 0:
        lines.append("")
        lines.append("A green run is not a finished migration. It means this diff added no quantum-vulnerable use.")
    elif counts["quantum-new"] and not result.baseline_present:
        lines.append("")
        lines.append(
            "Next: pqcscan baseline write <path> --reason \"why these stay for now\" "
            "and commit .pqcscan-baseline.json. CI fails only on findings that file does not name."
        )
    lines.append("")
    lines.append("Detectors")
    for status in result.statuses:
        lines.append(f"  {status.name:<12} {status.state:<10} {status.finding_count:>4}  {status.detail}")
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
        lines.append("Drafts, labeled suggested, verify before merging, are in suggestions.md.")
    lines.append("")
    return "\n".join(lines)


def markdown_report(result: ScanResult) -> str:
    parts = [
        f"# PQC Scan {__version__}",
        "",
        f"Project `{result.root_name}`.",
        "",
        _DISCLAIMER,
        "",
        "## Counts",
        "",
    ]
    for line in _count_lines(result):
        parts.append(f"- {line}")
    parts.append("")
    parts.append("## Tickets")
    parts.append("")
    counts = _tally(result)
    groups = ticket_groups(result)
    if not groups:
        if counts["quantum-known"]:
            parts.append("No new quantum-vulnerable findings. The baseline still names the ones already accepted.")
        else:
            parts.append("No new quantum-vulnerable findings outside test fixtures.")
        parts.append("")
    for items in groups[:5]:
        parts.append(f"- {group_title(items)}")
    if len(groups) > 5:
        parts.append(f"- {len(groups) - 5} more groups are in the HTML report.")
    parts.append("")
    if result.baseline_present and counts["quantum-new"] == 0:
        parts.append("A green run is not a finished migration. It means this diff added no quantum-vulnerable use.")
        parts.append("")
    elif counts["quantum-new"] and not result.baseline_present:
        parts.append(
            'Next: `pqcscan baseline write <path> --reason "why these stay for now"` '
            "and commit `.pqcscan-baseline.json`. CI fails only on findings that file does not name."
        )
        parts.append("")
    omitted = _fixture_lines(result)
    if omitted:
        parts.append("## Fixtures omitted from tickets")
        parts.append("")
        for row in omitted:
            parts.append(f"- {row}")
        parts.append("")
    parts.append("## Where the work sits")
    parts.append("")
    for name, items, _effort in migration_groups(result.assets):
        parts.append(f"### {name or 'unassigned'}")
        parts.append("")
        for asset in items:
            parts.append(f"- `{_where(asset)}` {asset.canonical} ({asset.primitive}). {recommended_action(asset)}")
        parts.append("")
    suppressed_rows = _suppressed_rows(result)
    if suppressed_rows:
        parts.append("## Suppressed")
        parts.append("")
        for row in suppressed_rows:
            parts.append(f"- {row}")
        parts.append("")
    ready = [asset for asset in result.assets if asset.classification == "pqc-ready" and not asset.suppressed]
    if ready:
        parts.append("## PQC-ready")
        parts.append("")
        for asset in ready:
            parts.append(f"- `{_where(asset)}` {asset.canonical}")
        parts.append("")
    if result.explanations:
        parts.append("## Explanations")
        parts.append("")
        parts.append("Each note is labeled suggested, verify before merging. The model is not the source of truth.")
        parts.append("")
        for bom_ref, text in sorted(result.explanations.items()):
            parts.append(f"### {bom_ref}")
            parts.append("")
            parts.append(text)
            parts.append("")
    parts.append("## Detectors")
    parts.append("")
    for status in result.statuses:
        parts.append(f"- **{status.name}** ({status.state}, {status.finding_count}): {status.detail}")
    parts.append("")
    if result.warnings:
        parts.append("## Warnings")
        parts.append("")
        for warning in result.warnings:
            parts.append(f"- {warning}")
        parts.append("")
    parts.append("Classification follows `docs/rules.md`. Detection did not use a model.")
    parts.append("")
    return "\n".join(parts)


def html_report(result: ScanResult) -> str:
    counts = _tally(result)
    groups = ticket_groups(result)
    def _section(title: str, chosen: list[list[Asset]]) -> str:
        if not chosen:
            return ""
        body = "".join(f"<li>{html.escape(group_title(items))}</li>" for items in chosen)
        return f"<h2>{html.escape(title)}</h2><ol>{body}</ol>"
    confidentiality = [items for items in groups if past_2031(items[0]) == "yes"]
    signatures = [
        items for items in groups
        if past_2031(items[0]) != "yes" and items[0].primitive == "signature"
    ]
    rest = [items for items in groups if items not in confidentiality and items not in signatures]
    sections = (
        _section("Confidentiality past the end of 2031", confidentiality)
        + _section("Signatures", signatures)
        + _section("Other new findings", rest)
    )
    if not sections:
        if counts["quantum-known"]:
            sections = "<h2>Tickets</h2><p>No new quantum-vulnerable findings. The baseline still names the ones already accepted.</p>"
        else:
            sections = "<h2>Tickets</h2><p>No new quantum-vulnerable findings outside test fixtures.</p>"
    fixture_items = "".join(f"<li>{html.escape(row)}</li>" for row in _fixture_lines(result))
    fixture_block = (
        f"<details><summary>Test fixtures omitted from tickets</summary><ul>{fixture_items}</ul></details>"
        if fixture_items
        else ""
    )
    plan = []
    for name, items, _effort in migration_groups(result.assets):
        body = "".join(
            f"<li><code>{html.escape(_where(asset))}</code> "
            f"{html.escape(asset.canonical)} ({html.escape(asset.primitive)}). "
            f"{html.escape(recommended_action(asset))}</li>"
            for asset in items
        )
        plan.append(
            f"<section class=\"group\"><h3>{html.escape(name or 'unassigned')}</h3>"
            f"<ul>{body}</ul></section>"
        )
    detectors = "".join(
        f"<li><strong>{html.escape(status.name)}</strong> "
        f"({html.escape(status.state)}, {status.finding_count}): {html.escape(status.detail)}</li>"
        for status in result.statuses
    )
    warnings = "".join(f"<li>{html.escape(warning)}</li>" for warning in result.warnings)
    baseline_note = ""
    if not result.baseline_present and counts["quantum-new"]:
        baseline_note = (
            "<p class=\"note\">No baseline file. These quantum-vulnerable findings are reported and will not fail CI "
            "until <code>.pqcscan-baseline.json</code> is committed. Findings that appear after that do fail.</p>"
        )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PQC Scan {html.escape(result.root_name)}</title>
<style>
:root {{ color-scheme: light; }}
body {{ margin: 0; background: #f3efe6; color: #1c1917; font: 15px/1.45 "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, serif; }}
main {{ max-width: 1080px; margin: 0 auto; padding: 32px 24px 64px; }}
header {{ display: flex; justify-content: space-between; gap: 24px; align-items: flex-end; border-bottom: 2px solid #1c1917; padding-bottom: 16px; }}
h1 {{ font-size: 28px; letter-spacing: -0.03em; margin: 0; }}
h2 {{ font-size: 18px; margin: 32px 0 8px; }}
h3 {{ font-size: 16px; margin: 0 0 4px; }}
.meta {{ margin: 4px 0 0; color: #57534e; }}
.counts {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-top: 20px; }}
.card {{ background: #fffdf8; border: 1px solid #d6d3d1; padding: 12px 14px; }}
.card b {{ display: block; font-size: 28px; font-variant-numeric: tabular-nums; letter-spacing: -0.04em; }}
.card span {{ color: #57534e; font-size: 13px; }}
table {{ width: 100%; border-collapse: collapse; background: #fffdf8; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e7e5e4; vertical-align: top; font-size: 14px; }}
th {{ font-size: 12px; letter-spacing: 0.04em; text-transform: uppercase; color: #57534e; }}
.num {{ font-variant-numeric: tabular-nums; }}
code {{ font-family: "IBM Plex Mono", "Source Code Pro", ui-monospace, monospace; font-size: 12px; }}
.muted {{ color: #57534e; font-size: 12px; }}
.band {{ display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 12px; }}
.band-critical {{ background: #7f1d1d; color: #fff; }}
.band-high {{ background: #9a3412; color: #fff; }}
.band-medium {{ background: #b45309; color: #fff; }}
.band-low {{ background: #a8a29e; color: #1c1917; }}
.band-info {{ background: #e7e5e4; color: #1c1917; }}
.group {{ background: #fffdf8; border: 1px solid #d6d3d1; padding: 12px 16px; margin: 10px 0; }}
.note {{ background: #ffedd5; border: 1px solid #fdba74; padding: 10px 12px; }}
footer {{ margin-top: 28px; color: #57534e; font-size: 13px; }}
@media (max-width: 800px) {{ .counts {{ grid-template-columns: 1fr 1fr; }} header {{ display: block; }} }}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>PQC Scan</h1>
    <p class="meta">{html.escape(result.root_name)} · version {__version__} · CycloneDX 1.6</p>
  </div>
  <p class="meta">{html.escape(_DISCLAIMER)}</p>
</header>
<section class="counts">
  <div class="card"><b>{counts["quantum-new"]}</b><span>new quantum-vulnerable</span></div>
  <div class="card"><b>{counts["quantum-known"]}</b><span>already in the baseline</span></div>
  <div class="card"><b>{counts["past-2031"]}</b><span>confidentiality past end of 2031</span></div>
  <div class="card"><b>{counts["omitted"]}</b><span>omitted from tickets</span></div>
</section>
{baseline_note}
{sections}
{fixture_block}
<h2>Where the work sits</h2>
{''.join(plan) if plan else '<p>Nothing to schedule.</p>'}
<h2>Detectors</h2>
<ul>{detectors}</ul>
{"<h2>Warnings</h2><ul>" + warnings + "</ul>" if warnings else ""}
<footer>Rules and sources are in docs/rules.md. Test fixtures and baselined rows are omitted from SARIF errors.</footer>
</main>
</body>
</html>
"""


def sarif_report(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for asset in result.assets:
        if asset.suppressed or is_fixture(asset):
            continue
        if asset.classification != "quantum-vulnerable" or asset.acknowledged:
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
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["cryptography", "pqc", asset.classification]},
            },
        )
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
                "locations": [_sarif_location(asset)],
                "partialFingerprints": {"pqcscanAsset/v1": asset.bom_ref},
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
                        "informationUri": "https://github.com/cyclonedx/specification",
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
        if not is_fixture(asset) or asset.classification != "quantum-vulnerable":
            continue
        rows.append(f"{_where(asset)} {asset.canonical}: test tree, kept out of the ticket list")
    return rows


def _suppressed_rows(result: ScanResult) -> list[str]:
    rows: list[str] = []
    for asset in result.assets:
        if asset.suppressed:
            rows.append(f"{_where(asset)} {asset.canonical}: {asset.suppression_reason}")
        rows.extend(f"{note} {asset.canonical}" for note in asset.suppressed_notes)
    return rows


def _where(asset: Asset) -> str:
    if asset.occurrences:
        first = asset.occurrences[0]
        if first.line:
            return f"{first.path}:{first.line}"
        if first.path:
            return first.path
    return asset.location_label


def _cell(value: str) -> str:
    return value.replace("|", "\\|")


def _active_quantum(result: ScanResult) -> list[Asset]:
    return [
        asset
        for asset in result.assets
        if asset.classification == "quantum-vulnerable" and not asset.suppressed
    ]


def _tally(result: ScanResult) -> dict[str, int]:
    return {
        "quantum-new": sum(
            1
            for asset in result.assets
            if asset.classification == "quantum-vulnerable"
            and not asset.suppressed
            and not asset.acknowledged
            and not is_fixture(asset)
        ),
        "quantum-known": sum(
            1
            for asset in result.assets
            if asset.classification == "quantum-vulnerable" and asset.acknowledged and not is_fixture(asset)
        ),
        "past-2031": sum(1 for asset in result.assets if past_2031(asset) == "yes" and not asset.suppressed and not is_fixture(asset)),
        "omitted": sum(1 for asset in result.assets if is_fixture(asset) or asset.classification in {"acceptable", "unspecified", "pqc-ready"}),
        "weakened": sum(1 for asset in result.assets if asset.classification == "weakened" and not asset.suppressed),
        "suppressed": len(_suppressed_rows(result)),
    }


def _count_lines(result: ScanResult) -> list[str]:
    counts = _tally(result)
    return [
        f"new quantum-vulnerable: {counts['quantum-new']}",
        f"already in the baseline: {counts['quantum-known']}",
        f"confidentiality past end of 2031: {counts['past-2031']}",
        f"omitted from tickets: {counts['omitted']}",
        f"classical defects off the ticket list: {counts['weakened']}",
    ]


def _sarif_location(asset: Asset) -> dict:
    file_occ = next((item for item in asset.occurrences if asset.location_kind == "file" and item.path), None)
    if file_occ:
        region: dict = {"startLine": file_occ.line or 1}
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": file_occ.path.replace("\\", "/")},
                "region": region,
            }
        }
    return {
        "logicalLocations": [
            {
                "name": asset.location_label,
                "kind": "namespace" if asset.location_kind == "host" else "package",
            }
        ]
    }
