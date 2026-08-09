"""Command-line entry point for the Advanced Network Log Analyzer."""

from __future__ import annotations

import argparse
from pathlib import Path

from network_analyzer import parse_folder

BASE_DIR = Path(__file__).resolve().parent


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parse and analyze network log files.")
    parser.add_argument("--input", default=str(BASE_DIR / "logs"), help="Folder containing log files")
    parser.add_argument("--output", default=str(BASE_DIR / "output"), help="Folder for generated reports")
    return parser


def main() -> int:
    args = build_argument_parser().parse_args()
    try:
        events, stats = parse_folder(args.input)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1

    print("Network Log Analyzer")
    print("=" * 60)
    print(f"Files read:    {stats['files']}")
    print(f"Lines found:   {stats['lines']}")
    print(f"Events parsed: {stats['parsed']}")
    print(f"Lines skipped: {len(stats['skipped'])}")
    print(f"First event:   {events[0]['timestamp']:%Y-%m-%d %H:%M:%S}")
    print(f"Last event:    {events[-1]['timestamp']:%Y-%m-%d %H:%M:%S}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

