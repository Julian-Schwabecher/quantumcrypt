"""Command line for pqcscan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pqcscan import __version__
from pqcscan.scan import format_terminal, run_scan, run_tls, write_baseline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqcscan",
        description="Inventory quantum-vulnerable cryptography. CI fails only on a new use missing from the baseline.",
    )
    parser.add_argument("--version", action="version", version=f"pqcscan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a directory or git URL")
    scan.add_argument("target", help="Directory or git URL")
    scan.add_argument("--output-dir", type=Path, default=Path("pqcscan-out"))
    scan.add_argument("--baseline", type=Path, default=None, help="Path to .pqcscan-baseline.json")
    scan.add_argument(
        "--fail-on",
        choices=("none", "quantum-vulnerable", "new-quantum-vulnerable"),
        default="none",
    )
    scan.add_argument(
        "--explain",
        action="store_true",
        help="Ask a model to explain findings. Requires PQCSCAN_LLM=1 and PQCSCAN_LLM_URL. Off by default.",
    )

    tls = sub.add_parser("tls", help="Scan TLS listeners with sslyze")
    tls.add_argument("targets", nargs="+", help="host or host:port")
    tls.add_argument("--output-dir", type=Path, default=Path("pqcscan-out"))
    tls.add_argument(
        "--fail-on",
        choices=("none", "quantum-vulnerable", "new-quantum-vulnerable"),
        default="none",
    )

    baseline = sub.add_parser("baseline", help="Write a baseline of current quantum-vulnerable findings")
    baseline_sub = baseline.add_subparsers(dest="baseline_command", required=True)
    write = baseline_sub.add_parser("write", help="Write .pqcscan-baseline.json")
    write.add_argument("target", help="Directory or git URL")
    write.add_argument("--reason", required=True, help="Why these findings are accepted for now")
    write.add_argument("--output", type=Path, default=Path(".pqcscan-baseline.json"))

    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            baseline_path = args.baseline
            if baseline_path is None and args.fail_on == "new-quantum-vulnerable":
                baseline_path = Path(".pqcscan-baseline.json")
            result = run_scan(
                args.target,
                args.output_dir,
                baseline=baseline_path,
                fail_on=args.fail_on,
                explain=args.explain,
            )
            sys.stdout.write(format_terminal(result))
            if any(status.name == "semgrep" and status.state == "ok" for status in result.statuses):
                sys.stdout.write(f"Wrote {args.output_dir.resolve()}\n")
            return result.exit_code
        if args.command == "tls":
            result = run_tls(args.targets, args.output_dir, fail_on=args.fail_on)
            sys.stdout.write(format_terminal(result))
            return result.exit_code
        code, message = write_baseline(args.target, args.reason, args.output)
        sys.stdout.write(message + "\n")
        return code
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
