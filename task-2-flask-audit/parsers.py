"""Readable parsers for the supplied Cisco, Huawei, Juniper, and log files."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

LOG_PATTERN = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<device>\S+)\s+(?P<severity>INFO|WARNING|ERROR|CRITICAL)\s+(?P<message>.+)$",
    re.IGNORECASE,
)


def _new_device(hostname: str, vendor: str, filename: str) -> dict:
    return {
        "hostname": hostname,
        "vendor": vendor,
        "source_file": filename,
        "interfaces": [],
        "routing_protocols": [],
        "bgp_neighbors": [],
        "acl_rules": [],
    }


def _interface(name: str) -> dict:
    return {
        "name": name,
        "description": "",
        "ip_address": "",
        "prefix_length": None,
        "subnet": "",
        "is_loopback0": name.lower() in {"loopback0", "lo0"},
    }


def _set_address(interface: dict, address: str, mask_or_prefix: str) -> None:
    try:
        parsed = ipaddress.ip_interface(f"{address}/{mask_or_prefix}")
    except ValueError:
        return
    interface["ip_address"] = str(parsed.ip)
    interface["prefix_length"] = parsed.network.prefixlen
    interface["subnet"] = str(parsed.network)


def detect_vendor(text: str) -> str:
    lowered = text.lower()
    if re.search(r"^hostname\s+", text, re.MULTILINE | re.IGNORECASE):
        return "Cisco"
    if re.search(r"^sysname\s+", text, re.MULTILINE | re.IGNORECASE):
        return "Huawei"
    if "host-name" in lowered and "interfaces {" in lowered:
        return "Juniper"
    raise ValueError("Unable to detect Cisco, Huawei, or Juniper configuration syntax")


def parse_cisco(text: str, filename: str) -> dict:
    hostname_match = re.search(r"^hostname\s+(\S+)", text, re.MULTILINE | re.IGNORECASE)
    if not hostname_match:
        raise ValueError(f"{filename}: Cisco hostname was not found")
    device = _new_device(hostname_match.group(1), "Cisco", filename)
    current_interface = None
    current_protocol = None
    current_acl = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line == "!":
            current_interface = current_protocol = current_acl = None
            continue
        if line.lower().startswith("interface "):
            current_interface = _interface(line.split(maxsplit=1)[1])
            device["interfaces"].append(current_interface)
            current_protocol = current_acl = None
            continue
        if line.lower().startswith("router ospf "):
            current_protocol = {
                "name": "OSPF",
                "process_id": line.split()[-1],
                "areas": [],
                "local_asn": None,
            }
            device["routing_protocols"].append(current_protocol)
            current_interface = current_acl = None
            continue
        if line.lower().startswith("router bgp "):
            current_protocol = {
                "name": "BGP",
                "process_id": "",
                "areas": [],
                "local_asn": line.split()[-1],
            }
            device["routing_protocols"].append(current_protocol)
            current_interface = current_acl = None
            continue
        acl_header = re.match(r"ip access-list\s+\S+\s+(\S+)", line, re.IGNORECASE)
        if acl_header:
            current_acl = acl_header.group(1)
            device["acl_rules"].append({"name": current_acl, "rule": "ACL declaration"})
            current_interface = current_protocol = None
            continue
        numbered_acl = re.match(r"access-list\s+(\S+)\s+(.+)", line, re.IGNORECASE)
        if numbered_acl:
            device["acl_rules"].append({"name": numbered_acl.group(1), "rule": numbered_acl.group(2)})
            continue

        if current_interface:
            if line.lower().startswith("description "):
                current_interface["description"] = line.split(maxsplit=1)[1]
            address = re.match(r"ip address\s+(\S+)\s+(\S+)", line, re.IGNORECASE)
            if address:
                _set_address(current_interface, address.group(1), address.group(2))
        elif current_protocol and current_protocol["name"] == "OSPF":
            area = re.search(r"\barea\s+(\S+)$", line, re.IGNORECASE)
            if area and area.group(1) not in current_protocol["areas"]:
                current_protocol["areas"].append(area.group(1))
        elif current_protocol and current_protocol["name"] == "BGP":
            neighbor = re.match(r"neighbor\s+(\S+)\s+remote-as\s+(\S+)", line, re.IGNORECASE)
            if neighbor:
                device["bgp_neighbors"].append(
                    {"address": neighbor.group(1), "remote_as": neighbor.group(2)}
                )
        elif current_acl and re.match(r"^(permit|deny)\b", line, re.IGNORECASE):
            device["acl_rules"].append({"name": current_acl, "rule": line})
    return device


def parse_huawei(text: str, filename: str) -> dict:
    hostname_match = re.search(r"^sysname\s+(\S+)", text, re.MULTILINE | re.IGNORECASE)
    if not hostname_match:
        raise ValueError(f"{filename}: Huawei sysname was not found")
    device = _new_device(hostname_match.group(1), "Huawei", filename)
    current_interface = None
    current_protocol = None
    current_acl = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("interface "):
            current_interface = _interface(line.split(maxsplit=1)[1])
            device["interfaces"].append(current_interface)
            current_protocol = current_acl = None
            continue
        if re.match(r"ospf\s+\S+", line, re.IGNORECASE):
            current_protocol = {
                "name": "OSPF",
                "process_id": line.split()[-1],
                "areas": [],
                "local_asn": None,
            }
            device["routing_protocols"].append(current_protocol)
            current_interface = current_acl = None
            continue
        if re.match(r"bgp\s+\S+", line, re.IGNORECASE):
            current_protocol = {
                "name": "BGP",
                "process_id": "",
                "areas": [],
                "local_asn": line.split()[-1],
            }
            device["routing_protocols"].append(current_protocol)
            current_interface = current_acl = None
            continue
        acl_header = re.match(r"acl number\s+(\S+)", line, re.IGNORECASE)
        if acl_header:
            current_acl = acl_header.group(1)
            device["acl_rules"].append({"name": current_acl, "rule": "ACL declaration"})
            current_interface = current_protocol = None
            continue
        if lowered == "return":
            current_interface = current_protocol = current_acl = None
            continue

        if current_interface:
            if lowered.startswith("description "):
                current_interface["description"] = line.split(maxsplit=1)[1]
            address = re.match(r"ip address\s+(\S+)\s+(\S+)", line, re.IGNORECASE)
            if address:
                _set_address(current_interface, address.group(1), address.group(2))
        elif current_protocol and current_protocol["name"] == "OSPF":
            area = re.match(r"area\s+(\S+)", line, re.IGNORECASE)
            if area and area.group(1) not in current_protocol["areas"]:
                current_protocol["areas"].append(area.group(1))
        elif current_protocol and current_protocol["name"] == "BGP":
            neighbor = re.match(r"peer\s+(\S+)\s+as-number\s+(\S+)", line, re.IGNORECASE)
            if neighbor:
                device["bgp_neighbors"].append(
                    {"address": neighbor.group(1), "remote_as": neighbor.group(2)}
                )
        elif current_acl and lowered.startswith("rule "):
            device["acl_rules"].append({"name": current_acl, "rule": line})
    return device


def parse_juniper(text: str, filename: str) -> dict:
    hostname_match = re.search(r"host-name\s+(\S+);", text, re.IGNORECASE)
    if not hostname_match:
        raise ValueError(f"{filename}: Juniper host-name was not found")
    device = _new_device(hostname_match.group(1), "Juniper", filename)
    depth = 0
    section = ""
    section_depth = -1
    current_interface = None
    interface_depth = -1
    current_protocol = None
    protocol_depth = -1
    current_filter = None
    filter_depth = -1

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        depth_before = depth

        if line == "interfaces {":
            section, section_depth = "interfaces", depth_before
        elif line == "protocols {":
            section, section_depth = "protocols", depth_before
        elif line == "firewall {":
            section, section_depth = "firewall", depth_before

        if section == "interfaces" and depth_before == section_depth + 1:
            interface_match = re.match(r"([\w./-]+)\s+\{", line)
            if interface_match:
                current_interface = _interface(interface_match.group(1))
                interface_depth = depth_before
                device["interfaces"].append(current_interface)
        elif current_interface:
            description = re.match(r'description\s+"([^"]+)";', line, re.IGNORECASE)
            if description:
                current_interface["description"] = description.group(1)
            address = re.match(r"address\s+(\S+)/(\d+);", line, re.IGNORECASE)
            if address:
                _set_address(current_interface, address.group(1), address.group(2))

        if section == "protocols" and depth_before == section_depth + 1:
            protocol_match = re.match(r"(ospf|bgp)\s+\{", line, re.IGNORECASE)
            if protocol_match:
                current_protocol = {
                    "name": protocol_match.group(1).upper(),
                    "process_id": "",
                    "areas": [],
                    "local_asn": None,
                }
                protocol_depth = depth_before
                device["routing_protocols"].append(current_protocol)
        elif current_protocol and current_protocol["name"] == "OSPF":
            area = re.match(r"area\s+(\S+)\s+\{", line, re.IGNORECASE)
            if area and area.group(1) not in current_protocol["areas"]:
                current_protocol["areas"].append(area.group(1))
        elif current_protocol and current_protocol["name"] == "BGP":
            neighbor = re.match(r"neighbor\s+(\S+);", line, re.IGNORECASE)
            if neighbor:
                device["bgp_neighbors"].append({"address": neighbor.group(1), "remote_as": ""})

        if section == "firewall":
            filter_match = re.match(r"filter\s+(\S+)\s+\{", line, re.IGNORECASE)
            if filter_match:
                current_filter = filter_match.group(1)
                filter_depth = depth_before
                device["acl_rules"].append({"name": current_filter, "rule": "Firewall filter"})
            elif current_filter and re.match(r"term\s+\S+\s+\{", line, re.IGNORECASE):
                device["acl_rules"].append({"name": current_filter, "rule": line.rstrip(" {")})

        depth += line.count("{") - line.count("}")
        if current_interface and depth <= interface_depth:
            current_interface = None
        if current_protocol and depth <= protocol_depth:
            current_protocol = None
        if current_filter and depth <= filter_depth:
            current_filter = None
        if section and depth <= section_depth:
            section = ""
    return device


def parse_config(text: str, filename: str) -> dict:
    vendor = detect_vendor(text)
    if vendor == "Cisco":
        return parse_cisco(text, filename)
    if vendor == "Huawei":
        return parse_huawei(text, filename)
    return parse_juniper(text, filename)


def parse_config_files(files: list[tuple[str, str]]) -> list[dict]:
    devices = [parse_config(text, filename) for filename, text in files]
    hostnames = [device["hostname"] for device in devices]
    duplicates = [name for name, count in Counter(hostnames).items() if count > 1]
    if duplicates:
        raise ValueError(f"Duplicate hostname(s): {', '.join(sorted(duplicates))}")
    return sorted(devices, key=lambda item: item["hostname"])


def _log_category(message: str) -> str:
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


def parse_log_files(files: list[tuple[str, str]]) -> tuple[list[dict], list[str]]:
    events = []
    warnings = []
    for filename, text in files:
        for line_number, raw in enumerate(text.splitlines(), start=1):
            if not raw.strip():
                continue
            match = LOG_PATTERN.match(raw.strip())
            if not match:
                warnings.append(f"{filename}:{line_number} was skipped")
                continue
            message = match.group("message")
            interface = re.search(r"\bInterface\s+(\S+)", message, re.IGNORECASE)
            neighbor = re.search(r"\bBGP neighbor\s+([0-9a-f:.]+)", message, re.IGNORECASE)
            source = re.search(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})", message, re.IGNORECASE)
            cpu = re.search(r"\bexceeded\s+(\d+(?:\.\d+)?)%", message, re.IGNORECASE)
            sensor = re.search(r"\bTemperature sensor\s+(\d+)", message, re.IGNORECASE)
            events.append(
                {
                    "timestamp": datetime.strptime(
                        f"{match.group('date')} {match.group('time')}", "%Y-%m-%d %H:%M:%S"
                    ),
                    "device": match.group("device"),
                    "severity": match.group("severity").upper(),
                    "message": message,
                    "category": _log_category(message),
                    "interface": interface.group(1) if interface else "",
                    "bgp_neighbor": neighbor.group(1) if neighbor else "",
                    "source_ip": source.group(1) if source else "",
                    "numeric_threshold": float(cpu.group(1)) if cpu else None,
                    "thermal_sensor": sensor.group(1) if sensor else "",
                    "risk_level": "",
                    "source_file": filename,
                }
            )
    events.sort(key=lambda item: item["timestamp"])
    _assign_log_risks(events)
    return events, warnings


def _raise_risk(event: dict, level: str) -> None:
    order = {"": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    if order[level] > order[event["risk_level"]]:
        event["risk_level"] = level


def _assign_log_risks(events: list[dict]) -> None:
    cpu_groups = defaultdict(list)
    snmp_groups = defaultdict(list)
    bgp_groups = defaultdict(list)
    interface_groups = defaultdict(list)

    for event in events:
        hour = event["timestamp"].replace(minute=0, second=0, microsecond=0)
        if event["category"] == "CPU" and event["numeric_threshold"] and event["numeric_threshold"] > 80:
            cpu_groups[(event["device"], hour)].append(event)
        if event["category"] == "SNMP/Security" and event["source_ip"]:
            snmp_groups[(event["device"], event["source_ip"])].append(event)
        if event["category"] == "BGP":
            bgp_groups[(event["device"], event["timestamp"].date())].append(event)
        if event["category"] == "Interface" and event["interface"]:
            interface_groups[(event["device"], event["interface"], hour)].append(event)
        if event["category"] == "Thermal" and "exceeded threshold" in event["message"].lower():
            _raise_risk(event, "Low")

    for spikes in cpu_groups.values():
        maximum = max(item["numeric_threshold"] for item in spikes)
        level = "Critical" if maximum >= 95 else "High" if len(spikes) > 2 else "Medium"
        for event in spikes:
            _raise_risk(event, level)
    for failures in snmp_groups.values():
        level = "High" if len(failures) >= 2 else "Medium"
        for event in failures:
            _raise_risk(event, level)
    for group in bgp_groups.values():
        down_events = [item for item in group if "went down" in item["message"].lower()]
        if len(down_events) > 2:
            for event in group:
                _raise_risk(event, "High")
            continue
        established = {}
        for event in group:
            neighbor = event["bgp_neighbor"]
            if "established" in event["message"].lower():
                established[neighbor] = event
            elif "went down" in event["message"].lower() and neighbor in established:
                first = established.pop(neighbor)
                if event["timestamp"] - first["timestamp"] <= timedelta(minutes=10):
                    _raise_risk(first, "Medium")
                    _raise_risk(event, "Medium")
    for group in interface_groups.values():
        down = None
        pairs = []
        for event in group:
            if "changed state to down" in event["message"].lower():
                down = event
            elif "changed state to up" in event["message"].lower() and down:
                if event["timestamp"] - down["timestamp"] <= timedelta(minutes=5):
                    pairs.append((down, event))
                down = None
        level = "Medium" if len(pairs) >= 2 else "Low"
        for pair in pairs:
            _raise_risk(pair[0], level)
            _raise_risk(pair[1], level)

