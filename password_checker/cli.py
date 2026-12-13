"""Command-line interface. Prompts without echo so the password is not saved in shell history."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from dataclasses import asdict

from .checker import check_password

BAR = ["#----", "##---", "###--", "####-", "#####"]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="password-checker",
        description="Estimate password strength (entropy, common-password list, patterns).",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--stdin", action="store_true", help="read one password per line from stdin (for testing word lists)"
    )
    args = parser.parse_args(argv)

    passwords = [line.rstrip("\n") for line in sys.stdin] if args.stdin else [getpass.getpass("Password: ")]
    for pw in passwords:
        report = check_password(pw)
        if args.json:
            print(json.dumps(asdict(report)))
            continue
        print(f"Strength : [{BAR[report.score]}] {report.label} ({report.entropy_bits} bits)")
        print(f"Length   : {report.password_length}   charset size: {report.charset_size}")
        print(f"Offline crack estimate: {report.crack_time}")
        for w in report.warnings:
            print(f"  ! {w}")
        for s in report.suggestions:
            print(f"  - {s}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
