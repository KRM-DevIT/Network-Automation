"""Write CSV reports and small charts for operational review."""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

EVENT_COLUMNS = (
    "Timestamp",
    "Device",
    "Severity",
    "Message",
    "Event_Category",
    "Interface",
    "BGP_Neighbor",
    "Source_IP",
    "Numeric_Threshold",
    "Thermal_Sensor",
    "Risk_Level",
    "Source_File",
)
RISK_COLUMNS = (
    "Device",
    "Event",
    "Event_Detail",
    "Count",
    "First_Seen",
    "Last_Seen",
    "Risk_Level",
    "Recommendation",
)


def event_to_row(event: dict) -> dict:
    threshold = event["numeric_threshold"]
    return {
        "Timestamp": event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
        "Device": event["device"],
        "Severity": event["severity"],
        "Message": event["message"],
        "Event_Category": event["category"],
        "Interface": event["interface"],
        "BGP_Neighbor": event["bgp_neighbor"],
        "Source_IP": event["source_ip"],
        "Numeric_Threshold": "" if threshold is None else f"{threshold:g}",
        "Thermal_Sensor": event["thermal_sensor"],
        "Risk_Level": event["risk_level"],
        "Source_File": event["source_file"],
    }


def write_csv_reports(events: list[dict], findings: list[dict], output_folder: str | Path) -> tuple[Path, Path]:
    output = Path(output_folder)
    output.mkdir(parents=True, exist_ok=True)
    events_path = output / "events.csv"
    risks_path = output / "risk_report.csv"

    with events_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=EVENT_COLUMNS)
        writer.writeheader()
        writer.writerows(event_to_row(event) for event in events)

    with risks_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=RISK_COLUMNS)
        writer.writeheader()
        writer.writerows(findings)

    return events_path, risks_path


def write_charts(events: list[dict], findings: list[dict], output_folder: str | Path) -> tuple[Path, Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    output = Path(output_folder)
    output.mkdir(parents=True, exist_ok=True)
    device_path = output / "events_by_device.png"
    risk_path = output / "risk_distribution.png"

    device_counts = Counter(event["device"] for event in events)
    devices = sorted(device_counts)
    fig, axis = plt.subplots(figsize=(7, 4))
    bars = axis.bar(devices, [device_counts[item] for item in devices], color="#2463a5")
    axis.bar_label(bars)
    axis.set_title("Normalized Events by Device")
    axis.set_xlabel("Device")
    axis.set_ylabel("Event count")
    fig.tight_layout()
    fig.savefig(device_path, dpi=150)
    plt.close(fig)

    levels = ["Low", "Medium", "High", "Critical"]
    colors = ["#2d8a56", "#d59b22", "#d66a25", "#b42318"]
    risk_counts = Counter(item["Risk_Level"] for item in findings)
    fig, axis = plt.subplots(figsize=(7, 4))
    bars = axis.bar(levels, [risk_counts[level] for level in levels], color=colors)
    axis.bar_label(bars)
    axis.set_title("Risk Summary Distribution")
    axis.set_xlabel("Risk level")
    axis.set_ylabel("Finding count")
    fig.tight_layout()
    fig.savefig(risk_path, dpi=150)
    plt.close(fig)

    return device_path, risk_path

