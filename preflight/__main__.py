from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .scanner import scan_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="preflight",
        description="Static preflight scanner for manual white-box security reviews.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan_p = sub.add_parser("scan", help="Scan a source directory")
    scan_p.add_argument("target", type=pathlib.Path, help="Target repository directory")
    scan_p.add_argument("--format", choices=("table", "json"), default="table")

    args = parser.parse_args(argv)
    findings = scan_directory(args.target.resolve())

    if args.format == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        if not findings:
            print("No preflight candidates flagged.")
            return 0
        print(f"{'RULE':<24} {'SEV':<8} {'LOCATION':<40} SUMMARY")
        print("-" * 105)
        for f in findings:
            loc = f"{f.path}:{f.line}"
            print(f"{f.rule_id:<24} {f.severity:<8} {loc:<40} {f.summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
