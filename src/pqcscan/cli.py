"""Command line for pqcscan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pqcscan import __version__
from pqcscan.scan import format_terminal, run_scan, run_tls, write_baseline

_EXIT_CODES = """exit codes:
  0  the scan finished and the gate passed
  1  the gate failed: a quantum-vulnerable use the baseline does not name,
     or with --require-hybrid a listener that offered no ML-KEM group
  2  the scan did not finish: a missing tool, an unreadable target, a bad baseline file
"""
_FAIL_ON = ("none", "quantum-vulnerable", "new-quantum-vulnerable")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqcscan",
        description="Inventory quantum-vulnerable cryptography. CI fails only on a new use missing from the baseline.",
        epilog=_EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"pqcscan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan a directory or git URL",
        epilog=_EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("target", nargs="?", default=".", help="Directory or git URL. Default: the current directory")
    scan.add_argument("--output-dir", type=Path, default=Path("pqcscan-out"))
    scan.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Baseline file. Default: .pqcscan-baseline.json at the root of the scanned tree, when it exists",
    )
    scan.add_argument(
        "--fail-on",
        choices=_FAIL_ON,
        default="none",
        help="none reports only. new-quantum-vulnerable fails on a use the baseline does not name. "
        "quantum-vulnerable fails on any use outside test trees",
    )
    scan.add_argument(
        "--explain",
        action="store_true",
        help="Ask a model to explain findings. Requires PQCSCAN_LLM=1 and PQCSCAN_LLM_URL. Off by default.",
    )

    tls = sub.add_parser(
        "tls",
        help="Scan TLS listeners with sslyze",
        epilog=_EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    tls.add_argument("targets", nargs="+", help="host, host:port, or an https:// URL")
    tls.add_argument("--output-dir", type=Path, default=Path("pqcscan-out"))
    tls.add_argument("--fail-on", choices=_FAIL_ON, default="none")
    tls.add_argument(
        "--require-hybrid",
        action="store_true",
        help="Exit 1 when a scanned listener offers no ML-KEM group, hybrid or pure",
    )

    baseline = sub.add_parser("baseline", help="Write a baseline of current quantum-vulnerable findings")
    baseline_sub = baseline.add_subparsers(dest="baseline_command", required=True)
    write = baseline_sub.add_parser(
        "write",
        help="Write .pqcscan-baseline.json. Entries already in the file keep their reason",
    )
    write.add_argument("target", nargs="?", default=".", help="Directory or git URL. Default: the current directory")
    write.add_argument("--reason", required=True, help="Why these findings are accepted for now")
    write.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Default: .pqcscan-baseline.json at the root of the scanned tree",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            result = run_scan(
                args.target,
                args.output_dir,
                baseline=args.baseline,
                fail_on=args.fail_on,
                explain=args.explain,
            )
            sys.stdout.write(format_terminal(result, suggestions_dir=str(args.output_dir)))
            sys.stdout.write(f"Wrote {args.output_dir.resolve()}\n")
            return result.exit_code
        if args.command == "tls":
            result = run_tls(
                args.targets,
                args.output_dir,
                fail_on=args.fail_on,
                require_hybrid=args.require_hybrid,
            )
            sys.stdout.write(format_terminal(result, suggestions_dir=str(args.output_dir)))
            if result.statuses and all(status.state != "missing" for status in result.statuses):
                sys.stdout.write(f"Wrote {args.output_dir.resolve()}\n")
            return result.exit_code
        code, message = write_baseline(args.target, args.reason, args.output)
        sys.stdout.write(message + "\n")
        return code
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
