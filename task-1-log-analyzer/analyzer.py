"""Command-line entry point for the Advanced Network Log Analyzer."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
from pathlib import Path

from network_analyzer import CATEGORIES, RISK_LEVELS, analyze_risks, parse_folder
from network_analyzer.reporting import write_charts, write_csv_reports
from network_analyzer.storage import write_database

BASE_DIR = Path(__file__).resolve().parent # Gets Current Directory 


def build_argument_parser_object() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parse and analyze network log files.")
    parser.add_argument("--input", default=str(BASE_DIR / "logs"), help="Folder containing .log or .txt files")
    parser.add_argument("--output", default=str(BASE_DIR / "output"), help="type --output \"FolderPath\" for generated reports")
    parser.add_argument("--date", help="Filter console results by date (YYYY-MM-DD)")
    parser.add_argument("--device", help="Filter console results by device")
    parser.add_argument("--severity", help="Filter console results by severity")
    parser.add_argument("--category", help=f"Filter by category: {', '.join(CATEGORIES)}")
    parser.add_argument("--risk", help=f"Filter by risk: {', '.join(RISK_LEVELS)}")
    return parser


def filter_events(events: list[dict], args: argparse.Namespace) -> list[dict]:
    selected = events
    if args.date:
        try:
            wanted_date = datetime.strptime(args.date, "%Y-%m-%d").date()
        except ValueError as exc:
            raise ValueError("--date must use YYYY-MM-DD format") from exc
        selected = [event for event in selected if event["timestamp"].date() == wanted_date]
    if args.device:
        selected = [event for event in selected if event["device"].lower() == args.device.lower()]
    if args.severity:
        selected = [event for event in selected if event["severity"].lower() == args.severity.lower()]
    if args.category:
        selected = [event for event in selected if event["category"].lower() == args.category.lower()]
    if args.risk:
        selected = [event for event in selected if event["risk_level"].lower() == args.risk.lower()]
    return selected


def print_events(events: list[dict], limit: int = 25) -> None:
    if not events:
        print("No events matched the selected filters.")
        return
    print(f"{'Timestamp':19}  {'Device':7}  {'Severity':8}  {'Category':14}  {'Risk':8}  Message")
    print("-" * 112)
    for event in events[:limit]:
        message = event["message"]
        if len(message) > 48:
            message = message[:45] + "..."
        print(
            f"{event['timestamp']:%Y-%m-%d %H:%M:%S}  "
            f"{event['device']:<7}  {event['severity']:<8}  "
            f"{event['category']:<14}  {event['risk_level'] or '-':<8}  {message}"
        )
    if len(events) > limit:
        print(f"... {len(events) - limit} additional matching event(s) not shown")


def display_path(path: Path) -> Path:
    """Prefer a reviewer-friendly task-relative path in console output."""

    try:
        return path.resolve().relative_to(BASE_DIR)
    except ValueError:
        return path


def main() -> int:
    parser = build_argument_parser_object()
    args   = parser.parse_args()

              #=== PIPELINE ===#
    try:
        events, stats = parse_folder(args.input)  #1

        findings = analyze_risks(events)          #2

        filtered = filter_events(events, args)    #3

    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}")
        return 1

    output = Path(args.output)
    events_csv, risk_csv = write_csv_reports(events, findings, output)
    database = write_database(events, findings, output / "network_events.db")
    device_chart, risk_chart = write_charts(events, findings, output)

    print("Network Log Analyzer")
    print("=" * 60)
    print(f"Files read:       {stats['files']}")
    print(f"Lines found:      {stats['lines']}")
    print(f"Events parsed:    {stats['parsed']}")
    print(f"Lines skipped:    {len(stats['skipped'])}")
    for skipped in stats["skipped"]:
        print(f"  Warning: {skipped['file']}:{skipped['line']} was skipped")

    risk_counts = Counter(item["Risk_Level"] for item in findings)
    print(f"Risk findings:    {len(findings)}")
    print(
        "Risk totals:      "
        + ", ".join(f"{level}={risk_counts[level]}" for level in RISK_LEVELS)
    )
    print("Generated files:")
    for path in (events_csv, risk_csv, database, device_chart, risk_chart):
        print(f"  - {display_path(path)}")

    filters_used = any((args.date, args.device, args.severity, args.category, args.risk))
    print()
    print("Filtered events" if filters_used else "Event preview")
    print(f"Matching events: {len(filtered)}")
    print_events(filtered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
