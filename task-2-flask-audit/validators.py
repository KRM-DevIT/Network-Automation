"""Network design checks used by the audit dashboard."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict


def _result(hostname: str, rule: str, status: str, severity: str, details: str) -> dict:
    return {
        "hostname": hostname,
        "rule": rule,
        "status": status,
        "severity": severity,
        "details": details,
    }


def _normal_area(value: str) -> str:
    return "0" if value == "0.0.0.0" else value


def validate_audit(devices: list[dict], log_events: list[dict]) -> list[dict]:
    results = []
    failed_subnet_hosts = set()

    for device in devices:
        has_loopback = any(item["is_loopback0"] for item in device["interfaces"])
        results.append(
            _result(
                device["hostname"],
                "Loopback0",
                "Pass" if has_loopback else "Fail",
                "Info" if has_loopback else "High",
                "Loopback0/lo0 is configured" if has_loopback else "Loopback0/lo0 is missing",
            )
        )

    addresses = defaultdict(list)
    network_groups = defaultdict(list)
    for device in devices:
        for interface in device["interfaces"]:
            if interface["ip_address"]:
                addresses[interface["ip_address"]].append((device, interface))
            if interface["subnet"] and not interface["is_loopback0"]:
                network_groups[interface["subnet"]].append((device, interface))

    for address, owners in sorted(addresses.items()):
        if len(owners) > 1:
            names = sorted({device["hostname"] for device, _ in owners})
            for hostname in names:
                results.append(
                    _result(
                        hostname,
                        "Duplicate IP address",
                        "Fail",
                        "High",
                        f"{address} is configured on {', '.join(names)}",
                    )
                )

    handled_network_pairs = set()
    network_items = [(ipaddress.ip_network(network), owners) for network, owners in network_groups.items()]
    for index, (network_a, owners_a) in enumerate(network_items):
        if len(owners_a) > 1:
            intentional = (
                len(owners_a) == 2
                and all("link to" in interface["description"].lower() for _, interface in owners_a)
            )
            if not intentional:
                names = sorted({device["hostname"] for device, _ in owners_a})
                for hostname in names:
                    failed_subnet_hosts.add(hostname)
                    results.append(
                        _result(
                            hostname,
                            "Subnet overlap",
                            "Fail",
                            "High",
                            f"{network_a} is reused by {', '.join(names)}",
                        )
                    )
            handled_network_pairs.add((str(network_a), str(network_a)))

        for network_b, owners_b in network_items[index + 1 :]:
            if network_a == network_b or not network_a.overlaps(network_b):
                continue
            pair = tuple(sorted((str(network_a), str(network_b))))
            if pair in handled_network_pairs:
                continue
            handled_network_pairs.add(pair)
            names = sorted(
                {device["hostname"] for device, _ in owners_a}
                | {device["hostname"] for device, _ in owners_b}
            )
            for hostname in names:
                failed_subnet_hosts.add(hostname)
                results.append(
                    _result(
                        hostname,
                        "Subnet overlap",
                        "Fail",
                        "High",
                        f"{network_a} overlaps {network_b} across {', '.join(names)}",
                    )
                )

    for device in devices:
        if device["hostname"] not in failed_subnet_hosts:
            results.append(
                _result(device["hostname"], "Subnet overlap", "Pass", "Info", "No unintended overlap detected")
            )

    ospf_areas = {}
    all_areas = []
    for device in devices:
        areas = {
            _normal_area(area)
            for protocol in device["routing_protocols"]
            if protocol["name"] == "OSPF"
            for area in protocol["areas"]
        }
        if areas:
            ospf_areas[device["hostname"]] = areas
            all_areas.extend(areas)
    if all_areas:
        expected_area = Counter(all_areas).most_common(1)[0][0]
        for hostname, areas in sorted(ospf_areas.items()):
            is_match = areas == {expected_area}
            results.append(
                _result(
                    hostname,
                    "OSPF area consistency",
                    "Pass" if is_match else "Fail",
                    "Info" if is_match else "Medium",
                    f"Declared area(s): {', '.join(sorted(areas))}; expected topology area: {expected_area}",
                )
            )

    bgp_asns = {}
    for device in devices:
        for protocol in device["routing_protocols"]:
            if protocol["name"] == "BGP" and protocol["local_asn"]:
                bgp_asns[device["hostname"]] = protocol["local_asn"]
    if bgp_asns:
        expected_asn = Counter(bgp_asns.values()).most_common(1)[0][0]
        for hostname, asn in sorted(bgp_asns.items()):
            is_match = asn == expected_asn
            results.append(
                _result(
                    hostname,
                    "BGP ASN consistency",
                    "Pass" if is_match else "Fail",
                    "Info" if is_match else "Medium",
                    f"Local ASN {asn}; expected internal topology ASN {expected_asn}",
                )
            )

    known_ip_asn = {}
    for device in devices:
        asn = bgp_asns.get(device["hostname"])
        if asn:
            for interface in device["interfaces"]:
                if interface["ip_address"]:
                    known_ip_asn[interface["ip_address"]] = (device["hostname"], asn)
    for device in devices:
        for neighbor in device["bgp_neighbors"]:
            target = known_ip_asn.get(neighbor["address"])
            if target and neighbor["remote_as"] and neighbor["remote_as"] != target[1]:
                results.append(
                    _result(
                        device["hostname"],
                        "BGP neighbor remote AS",
                        "Fail",
                        "High",
                        f"Neighbor {neighbor['address']} ({target[0]}) expects AS {target[1]}, configured {neighbor['remote_as']}",
                    )
                )

    risky_by_device = defaultdict(list)
    for event in log_events:
        if event["risk_level"] in {"High", "Critical"}:
            risky_by_device[event["device"]].append(event)
    for device in devices:
        risky = risky_by_device.get(device["hostname"], [])
        if risky:
            highest = "Critical" if any(item["risk_level"] == "Critical" for item in risky) else "High"
            results.append(
                _result(
                    device["hostname"],
                    "Operational log risk",
                    "Fail",
                    highest,
                    f"{len(risky)} High/Critical event(s); latest: {risky[-1]['message']}",
                )
            )
        else:
            results.append(
                _result(device["hostname"], "Operational log risk", "Pass", "Info", "No High/Critical linked events")
            )

    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Info": 3}
    return sorted(results, key=lambda item: (severity_order[item["severity"]], item["hostname"], item["rule"], item["details"]))

