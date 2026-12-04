"""Command line entry for the inventory scanner."""

from __future__ import annotations

import argparse
import sys

from pqc_scan.report import to_json, to_text
from pqc_scan.scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-scan",
        description=(
            "Inventory classical public-key cryptography (RSA, ECDSA, JWT RS256/ES256, "
            "TLS cipher policies) in a source tree. Does not open environment files or "
            "private keys, and does not send anything off the machine."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="File or directory to scan. Defaults to the current directory.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format. Default: text.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = scan_path(args.path)
    except FileNotFoundError:
        print(f"path not found: {args.path}", file=sys.stderr)
        return 2

    rendered = to_json(result) if args.format == "json" else to_text(result)
    sys.stdout.write(rendered)
    if not rendered.endswith("\n"):
        sys.stdout.write("\n")
    return 1 if result.classical() else 0


if __name__ == "__main__":
    raise SystemExit(main())
