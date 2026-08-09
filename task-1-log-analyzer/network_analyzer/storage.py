"""Store normalized events and risk summaries in SQLite."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def write_database(events: list[dict], findings: list[dict], database_path: str | Path) -> Path:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    # Start from a new file so repeated runs produce the same SQLite layout,
    # instead of retaining free pages from an older database.
    if path.exists():
        path.unlink()

    with sqlite3.connect(path) as connection:
        connection.executescript(
            """
            DROP TABLE IF EXISTS events;
            DROP TABLE IF EXISTS risk_summary;

            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                device TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                event_category TEXT NOT NULL,
                interface TEXT,
                bgp_neighbor TEXT,
                source_ip TEXT,
                numeric_threshold REAL,
                thermal_sensor TEXT,
                risk_level TEXT,
                source_file TEXT NOT NULL
            );

            CREATE TABLE risk_summary (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device TEXT NOT NULL,
                event TEXT NOT NULL,
                event_detail TEXT NOT NULL,
                count INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                recommendation TEXT NOT NULL
            );

            CREATE INDEX idx_events_device ON events(device);
            CREATE INDEX idx_events_timestamp ON events(timestamp);
            CREATE INDEX idx_events_category ON events(event_category);
            CREATE INDEX idx_events_risk ON events(risk_level);
            """
        )
        connection.executemany(
            """
            INSERT INTO events (
                timestamp, device, severity, message, event_category, interface,
                bgp_neighbor, source_ip, numeric_threshold, thermal_sensor,
                risk_level, source_file
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    event["device"],
                    event["severity"],
                    event["message"],
                    event["category"],
                    event["interface"],
                    event["bgp_neighbor"],
                    event["source_ip"],
                    event["numeric_threshold"],
                    event["thermal_sensor"],
                    event["risk_level"],
                    event["source_file"],
                )
                for event in events
            ],
        )
        connection.executemany(
            """
            INSERT INTO risk_summary (
                device, event, event_detail, count, first_seen, last_seen,
                risk_level, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    item["Device"],
                    item["Event"],
                    item["Event_Detail"],
                    item["Count"],
                    item["First_Seen"],
                    item["Last_Seen"],
                    item["Risk_Level"],
                    item["Recommendation"],
                )
                for item in findings
            ],
        )
        connection.commit()
    return path
