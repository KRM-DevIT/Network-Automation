"""Parse the assessment's network log format into normalized event records."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

CATEGORIES = (
    "Interface",
    "BGP",
    "CPU",
    "Thermal",
    "SNMP/Security",
    "Other",
)

LINE_PATTERN = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<device>\S+)\s+"
    r"(?P<severity>INFO|WARNING|ERROR|CRITICAL)\s+"
    r"(?P<message>.+)$",
    re.IGNORECASE,
)
INTERFACE_PATTERN = re.compile(r"\bInterface\s+(?P<value>\S+)", re.IGNORECASE)
BGP_PATTERN = re.compile(r"\bBGP\s+neighbor\s+(?P<value>[0-9a-f:.]+)", re.IGNORECASE)
SOURCE_IP_PATTERN = re.compile(r"\bfrom\s+(?P<value>\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE)
CPU_PATTERN = re.compile(r"\bexceeded\s+(?P<value>\d+(?:\.\d+)?)%", re.IGNORECASE)
SENSOR_PATTERN = re.compile(r"\bTemperature\s+sensor\s+(?P<value>\d+)\b", re.IGNORECASE)


def _match_value(pattern: re.Pattern[str], message: str) -> str:
    match = pattern.search(message)
    return match.group("value") if match else ""


def classify_message(message: str) -> str:
    """Return one of the assessment's six event categories."""

    lowered = message.lower()
    if "interface" in lowered:
        return "Interface"
    if "bgp neighbor" in lowered:
        return "BGP"
    if "cpu utilization" in lowered:
        return "CPU"
    if "temperature sensor" in lowered:
        return "Thermal"
    if "snmp authentication failure" in lowered:
        return "SNMP/Security"
    return "Other"


def parse_line(line: str, source_file: str = "") -> dict | None:
    """Parse one log line. Return ``None`` when its format is not recognized."""

    match = LINE_PATTERN.match(line.strip())
    if not match:
        return None

    message = match.group("message").strip()
    category = classify_message(message)
    threshold_text = _match_value(CPU_PATTERN, message)

    return {
        "timestamp": datetime.strptime(
            f"{match.group('date')} {match.group('time')}", "%Y-%m-%d %H:%M:%S"
        ),
        "device": match.group("device"),
        "severity": match.group("severity").upper(),
        "message": message,
        "category": category,
        "interface": _match_value(INTERFACE_PATTERN, message),
        "bgp_neighbor": _match_value(BGP_PATTERN, message),
        "source_ip": _match_value(SOURCE_IP_PATTERN, message),
        "numeric_threshold": float(threshold_text) if threshold_text else None,
        "thermal_sensor": _match_value(SENSOR_PATTERN, message),
        "source_file": source_file,
        "risk_level": "",
    }


def parse_folder(input_folder: str | Path) -> tuple[list[dict], dict]:
    """Parse every .log and .txt file in a folder and return events plus statistics."""

    folder = Path(input_folder)
    if not folder.exists() or not folder.is_dir():
        raise FileNotFoundError(f"Input folder does not exist: {folder}")

    files = sorted(
        path for path in folder.iterdir() if path.is_file() and path.suffix.lower() in {".log", ".txt"}
    )
    if not files:
        raise ValueError(f"No .log or .txt files found in: {folder}")

    events: list[dict] = []
    skipped: list[dict] = []
    total_lines = 0

    for path in files:
        with path.open("r", encoding="utf-8-sig") as stream:
            for line_number, raw_line in enumerate(stream, start=1):
                if not raw_line.strip():
                    continue
                total_lines += 1
                event = parse_line(raw_line, path.name)
                if event is None:
                    skipped.append(
                        {"file": path.name, "line": line_number, "text": raw_line.strip()}
                    )
                else:
                    events.append(event)

    events.sort(key=lambda event: (event["timestamp"], event["device"], event["message"]))
    return events, {
        "files": len(files),
        "lines": total_lines,
        "parsed": len(events),
        "skipped": skipped,
    }

