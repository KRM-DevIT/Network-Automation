"""Detect the operational risks requested in the assessment."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

RISK_LEVELS = ("Low", "Medium", "High", "Critical")
RISK_RANK = {"": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _set_risk(event: dict, risk_level: str) -> None:
    """Keep the highest risk when one event matches more than one rule."""

    if RISK_RANK[risk_level] > RISK_RANK[event.get("risk_level", "")]:
        event["risk_level"] = risk_level


def _finding(
    device: str,
    event_name: str,
    detail: str,
    count: int,
    first_seen: datetime,
    last_seen: datetime,
    risk_level: str,
    recommendation: str,
) -> dict:
    return {
        "Device": device,
        "Event": event_name,
        "Event_Detail": detail,
        "Count": count,
        "First_Seen": first_seen.strftime("%Y-%m-%d %H:%M:%S"),
        "Last_Seen": last_seen.strftime("%Y-%m-%d %H:%M:%S"),
        "Risk_Level": risk_level,
        "Recommendation": recommendation,
    }


def _interface_findings(events: list[dict]) -> list[dict]:
    flap_pairs: list[tuple[dict, dict]] = []
    latest_down: dict[tuple[str, str], dict] = {}

    for event in events:
        if event["category"] != "Interface" or not event["interface"]:
            continue
        message = event["message"].lower()
        key = (event["device"], event["interface"])
        if "changed state to down" in message:
            latest_down[key] = event
        elif "changed state to up" in message and key in latest_down:
            down_event = latest_down.pop(key)
            duration = event["timestamp"] - down_event["timestamp"]
            if timedelta(0) <= duration <= timedelta(minutes=5):
                flap_pairs.append((down_event, event))

    grouped: dict[tuple[str, str, datetime], list[tuple[dict, dict]]] = defaultdict(list)
    for pair in flap_pairs:
        down_event = pair[0]
        hour = down_event["timestamp"].replace(minute=0, second=0, microsecond=0)
        grouped[(down_event["device"], down_event["interface"], hour)].append(pair)

    findings = []
    for (device, interface, hour), pairs in sorted(grouped.items()):
        risk = "Medium" if len(pairs) >= 2 else "Low"
        for down_event, up_event in pairs:
            _set_risk(down_event, risk)
            _set_risk(up_event, risk)
        findings.append(
            _finding(
                device,
                "Interface Flap",
                f"{interface}: {len(pairs)} down/up transition(s) within 5 minutes during {hour:%Y-%m-%d %H:00}",
                len(pairs),
                pairs[0][0]["timestamp"],
                pairs[-1][1]["timestamp"],
                risk,
                "Check cabling, optics, errors, and interface stability.",
            )
        )
    return findings


def _bgp_findings(events: list[dict]) -> list[dict]:
    groups: dict[tuple[str, object], list[dict]] = defaultdict(list)
    for event in events:
        if event["category"] == "BGP" and event["bgp_neighbor"]:
            groups[(event["device"], event["timestamp"].date())].append(event)

    findings = []
    for (device, day), group in sorted(groups.items()):
        group.sort(key=lambda item: item["timestamp"])
        down_events = [item for item in group if "went down" in item["message"].lower()]
        quick_events: list[dict] = []
        established: dict[str, dict] = {}
        for event in group:
            lowered = event["message"].lower()
            neighbor = event["bgp_neighbor"]
            if "established" in lowered:
                established[neighbor] = event
            elif "went down" in lowered and neighbor in established:
                established_event = established.pop(neighbor)
                duration = event["timestamp"] - established_event["timestamp"]
                if timedelta(0) <= duration <= timedelta(minutes=10):
                    quick_events.extend([established_event, event])

        if not quick_events and len(down_events) <= 2:
            continue

        risk = "High" if len(down_events) > 2 else "Medium"
        affected = group if risk == "High" else quick_events
        for event in affected:
            _set_risk(event, risk)
        neighbors = sorted({event["bgp_neighbor"] for event in down_events})
        detail = (
            f"Neighbor(s) {', '.join(neighbors)}: {len(down_events)} down event(s) on {day}; "
            f"{len(quick_events) // 2} occurred within 10 minutes of establishment"
        )
        findings.append(
            _finding(
                device,
                "BGP Instability",
                detail,
                len(down_events),
                group[0]["timestamp"],
                group[-1]["timestamp"],
                risk,
                "Review peer reachability, routing policy, timers, and transport stability.",
            )
        )
    return findings


def _cpu_findings(events: list[dict]) -> list[dict]:
    groups: dict[tuple[str, datetime], list[dict]] = defaultdict(list)
    for event in events:
        threshold = event.get("numeric_threshold")
        if event["category"] == "CPU" and threshold is not None and threshold > 80:
            hour = event["timestamp"].replace(minute=0, second=0, microsecond=0)
            groups[(event["device"], hour)].append(event)

    findings = []
    for (device, hour), spikes in sorted(groups.items()):
        maximum = max(event["numeric_threshold"] for event in spikes)
        if maximum >= 95:
            risk = "Critical"
        elif len(spikes) > 2:
            risk = "High"
        else:
            risk = "Medium"
        for event in spikes:
            _set_risk(event, risk)
        findings.append(
            _finding(
                device,
                "CPU Spike",
                f"{len(spikes)} spike(s) above 80% during {hour:%Y-%m-%d %H:00}; maximum {maximum:g}%",
                len(spikes),
                spikes[0]["timestamp"],
                spikes[-1]["timestamp"],
                risk,
                "Inspect active processes and traffic load; verify device capacity.",
            )
        )
    return findings


def _snmp_findings(events: list[dict]) -> list[dict]:
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for event in events:
        if event["category"] == "SNMP/Security" and event["source_ip"]:
            groups[(event["device"], event["source_ip"])].append(event)

    findings = []
    for (device, source_ip), failures in sorted(groups.items()):
        failures.sort(key=lambda item: item["timestamp"])
        risk = "High" if len(failures) >= 2 else "Medium"
        for event in failures:
            _set_risk(event, risk)
        findings.append(
            _finding(
                device,
                "SNMP Authentication Failure",
                f"Source {source_ip} generated {len(failures)} authentication failure(s)",
                len(failures),
                failures[0]["timestamp"],
                failures[-1]["timestamp"],
                risk,
                "Verify the source, rotate credentials if needed, and restrict SNMP access.",
            )
        )
    return findings


def _thermal_findings(events: list[dict]) -> list[dict]:
    pending: dict[tuple[str, str], list[dict]] = defaultdict(list)
    findings = []

    for event in events:
        if event["category"] != "Thermal" or not event["thermal_sensor"]:
            continue
        key = (event["device"], event["thermal_sensor"])
        lowered = event["message"].lower()
        if "exceeded threshold" in lowered:
            pending[key].append(event)
        elif "returned to normal" in lowered and pending[key]:
            alarm = pending[key].pop(0)
            seconds = int((event["timestamp"] - alarm["timestamp"]).total_seconds())
            if seconds < 0:
                pending[key].insert(0, alarm)
                continue
            _set_risk(alarm, "Low")
            _set_risk(event, "Low")
            findings.append(
                _finding(
                    alarm["device"],
                    "Thermal Alarm",
                    f"Sensor {alarm['thermal_sensor']} recovered in approximately {seconds} seconds",
                    1,
                    alarm["timestamp"],
                    event["timestamp"],
                    "Low",
                    "Monitor cooling and airflow; investigate recurring thermal alarms.",
                )
            )

    for (device, sensor), alarms in sorted(pending.items()):
        for alarm in alarms:
            _set_risk(alarm, "Medium")
            findings.append(
                _finding(
                    device,
                    "Thermal Alarm",
                    f"Sensor {sensor} exceeded its threshold with no recovery message",
                    1,
                    alarm["timestamp"],
                    alarm["timestamp"],
                    "Medium",
                    "Check temperature, fans, airflow, and sensor health immediately.",
                )
            )
    return findings


def analyze_risks(events: list[dict]) -> list[dict]:
    """Annotate normalized events and return summarized risk records."""

    for event in events:
        event["risk_level"] = ""

    findings = []
    findings.extend(_interface_findings(events))
    findings.extend(_bgp_findings(events))
    findings.extend(_cpu_findings(events))
    findings.extend(_snmp_findings(events))
    findings.extend(_thermal_findings(events))
    return sorted(
        findings,
        key=lambda item: (item["First_Seen"], item["Device"], item["Event"], item["Event_Detail"]),
    )
