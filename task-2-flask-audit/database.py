"""SQLite schema, writes, and dashboard reads for Task 2."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL UNIQUE,
    vendor TEXT NOT NULL,
    source_file TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS interfaces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    ip_address TEXT,
    prefix_length INTEGER,
    subnet TEXT,
    is_loopback0 INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS routing_protocols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    process_id TEXT,
    area TEXT,
    local_asn TEXT
);
CREATE TABLE IF NOT EXISTS bgp_neighbors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    remote_as TEXT
);
CREATE TABLE IF NOT EXISTS acl_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    rule TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS log_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    device TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    risk_level TEXT,
    source_file TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS validation_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL,
    rule TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_log_events_device ON log_events(device);
CREATE INDEX IF NOT EXISTS idx_validation_hostname ON validation_results(hostname);
"""


def connect(database_path: str | Path) -> sqlite3.Connection:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize(database_path: str | Path) -> None:
    with connect(database_path) as connection:
        connection.executescript(SCHEMA)


def replace_audit(database_path: str | Path, devices: list[dict], log_events: list[dict], validations: list[dict]) -> None:
    with connect(database_path) as connection:
        connection.executescript(SCHEMA)
        connection.execute("BEGIN")
        for table in (
            "interfaces",
            "routing_protocols",
            "bgp_neighbors",
            "acl_rules",
            "log_events",
            "validation_results",
            "devices",
        ):
            connection.execute(f"DELETE FROM {table}")

        device_ids = {}
        for device in devices:
            cursor = connection.execute(
                "INSERT INTO devices(hostname, vendor, source_file) VALUES (?, ?, ?)",
                (device["hostname"], device["vendor"], device["source_file"]),
            )
            device_ids[device["hostname"]] = cursor.lastrowid
            for interface in device["interfaces"]:
                connection.execute(
                    """INSERT INTO interfaces(
                        device_id, name, description, ip_address, prefix_length, subnet, is_loopback0
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        cursor.lastrowid,
                        interface["name"],
                        interface["description"],
                        interface["ip_address"],
                        interface["prefix_length"],
                        interface["subnet"],
                        int(interface["is_loopback0"]),
                    ),
                )
            for protocol in device["routing_protocols"]:
                areas = protocol["areas"] or [""]
                for area in areas:
                    connection.execute(
                        "INSERT INTO routing_protocols(device_id, name, process_id, area, local_asn) VALUES (?, ?, ?, ?, ?)",
                        (cursor.lastrowid, protocol["name"], protocol["process_id"], area, protocol["local_asn"]),
                    )
            for neighbor in device["bgp_neighbors"]:
                connection.execute(
                    "INSERT INTO bgp_neighbors(device_id, address, remote_as) VALUES (?, ?, ?)",
                    (cursor.lastrowid, neighbor["address"], neighbor["remote_as"]),
                )
            for rule in device["acl_rules"]:
                connection.execute(
                    "INSERT INTO acl_rules(device_id, name, rule) VALUES (?, ?, ?)",
                    (cursor.lastrowid, rule["name"], rule["rule"]),
                )

        connection.executemany(
            """INSERT INTO log_events(timestamp, device, severity, category, message, risk_level, source_file)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    event["device"],
                    event["severity"],
                    event["category"],
                    event["message"],
                    event["risk_level"],
                    event["source_file"],
                )
                for event in log_events
            ],
        )
        connection.executemany(
            """INSERT INTO validation_results(hostname, rule, status, severity, details)
               VALUES (?, ?, ?, ?, ?)""",
            [
                (item["hostname"], item["rule"], item["status"], item["severity"], item["details"])
                for item in validations
            ],
        )
        connection.commit()


def has_data(database_path: str | Path) -> bool:
    initialize(database_path)
    with connect(database_path) as connection:
        return connection.execute("SELECT EXISTS(SELECT 1 FROM devices)").fetchone()[0] == 1


def load_audit(database_path: str | Path) -> dict:
    initialize(database_path)
    with connect(database_path) as connection:
        devices = [
            dict(row)
            for row in connection.execute(
                """SELECT d.hostname, d.vendor, d.source_file,
                          COUNT(DISTINCT i.id) AS interface_count,
                          GROUP_CONCAT(DISTINCT p.name) AS protocols,
                          CASE WHEN SUM(CASE WHEN v.status = 'Fail' THEN 1 ELSE 0 END) > 0
                               THEN 'Fail' ELSE 'Pass' END AS validation_status
                   FROM devices d
                   LEFT JOIN interfaces i ON i.device_id = d.id
                   LEFT JOIN routing_protocols p ON p.device_id = d.id
                   LEFT JOIN validation_results v ON v.hostname = d.hostname
                   GROUP BY d.id ORDER BY d.hostname"""
            )
        ]
        interfaces = [
            dict(row)
            for row in connection.execute(
                "SELECT d.hostname, i.* FROM interfaces i JOIN devices d ON d.id = i.device_id ORDER BY d.hostname, i.name"
            )
        ]
        protocols = [
            dict(row)
            for row in connection.execute(
                "SELECT d.hostname, p.* FROM routing_protocols p JOIN devices d ON d.id = p.device_id ORDER BY d.hostname, p.name"
            )
        ]
        neighbors = [
            dict(row)
            for row in connection.execute(
                "SELECT d.hostname, b.* FROM bgp_neighbors b JOIN devices d ON d.id = b.device_id ORDER BY d.hostname, b.address"
            )
        ]
        acl_rules = [
            dict(row)
            for row in connection.execute(
                "SELECT d.hostname, a.* FROM acl_rules a JOIN devices d ON d.id = a.device_id ORDER BY d.hostname, a.name, a.id"
            )
        ]
        validations = [dict(row) for row in connection.execute("SELECT * FROM validation_results ORDER BY id")]
        log_events = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM log_events ORDER BY timestamp DESC, id DESC"
            )
        ]
    return {
        "devices": devices,
        "interfaces": interfaces,
        "protocols": protocols,
        "neighbors": neighbors,
        "acl_rules": acl_rules,
        "validations": validations,
        "log_events": log_events,
    }

