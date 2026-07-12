"""Command-line entry point.

Usage:
    python -m webscan example.com https://example.org:8443 10.0.0.5:8080
    python -m webscan --json --timeout 3 example.com
    python -m webscan --file targets.txt
"""

from __future__ import annotations

import argparse
import sys

from .scanner import scan
from .report import to_json, to_table


def _load_targets(args: argparse.Namespace) -> list[str]:
    targets = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            targets += [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    return targets


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="webscan", description="Scan web services for status, TLS health, and tech stack.")
    p.add_argument("targets", nargs="*", help="host, host:port, or full URL")
    p.add_argument("-f", "--file", help="read newline-separated targets from a file")
    p.add_argument("-t", "--timeout", type=float, default=5.0, help="per-probe timeout in seconds")
    p.add_argument("-c", "--concurrency", type=int, default=8, help="number of concurrent scans")
    p.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = _load_targets(args)
    if not targets:
        print("no targets given (pass hostnames or --file)", file=sys.stderr)
        return 2

    results = scan(targets, timeout=args.timeout, concurrency=args.concurrency)
    print(to_json(results) if args.json else to_table(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
