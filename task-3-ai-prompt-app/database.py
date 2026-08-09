"""SQLite prompt-history storage for Task 3."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS prompt_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    prompt TEXT NOT NULL,
    template TEXT NOT NULL,
    provider_mode TEXT NOT NULL,
    response TEXT NOT NULL,
    status TEXT NOT NULL,
    error_message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_prompt_timestamp ON prompt_history(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_prompt_template ON prompt_history(template);
CREATE INDEX IF NOT EXISTS idx_prompt_status ON prompt_history(status);
"""


def connect(database_path: str | Path) -> sqlite3.Connection:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize(database_path: str | Path) -> None:
    with connect(database_path) as connection:
        connection.executescript(SCHEMA)


def add_history(
    database_path: str | Path,
    prompt: str,
    template: str,
    provider_mode: str,
    response: str,
    status: str,
    error_message: str = "",
) -> int:
    with connect(database_path) as connection:
        connection.executescript(SCHEMA)
        cursor = connection.execute(
            """INSERT INTO prompt_history(
                timestamp, prompt, template, provider_mode, response, status, error_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                datetime.now().astimezone().isoformat(timespec="seconds"),
                prompt,
                template,
                provider_mode,
                response,
                status,
                error_message,
            ),
        )
        connection.commit()
        return int(cursor.lastrowid)


def search_history(database_path: str | Path, keyword: str = "", limit: int = 100) -> list[dict]:
    initialize(database_path)
    with connect(database_path) as connection:
        if keyword.strip():
            pattern = f"%{keyword.strip()}%"
            rows = connection.execute(
                """SELECT * FROM prompt_history
                   WHERE prompt LIKE ? OR response LIKE ? OR template LIKE ?
                   ORDER BY id DESC LIMIT ?""",
                (pattern, pattern, pattern, limit),
            )
        else:
            rows = connection.execute(
                "SELECT * FROM prompt_history ORDER BY id DESC LIMIT ?", (limit,)
            )
        return [dict(row) for row in rows]


def usage_counts(database_path: str | Path) -> list[dict]:
    initialize(database_path)
    with connect(database_path) as connection:
        return [
            dict(row)
            for row in connection.execute(
                """SELECT template, COUNT(*) AS count
                   FROM prompt_history WHERE status = 'success'
                   GROUP BY template ORDER BY count DESC, template"""
            )
        ]


def all_history(database_path: str | Path) -> list[dict]:
    initialize(database_path)
    with connect(database_path) as connection:
        return [
            dict(row)
            for row in connection.execute("SELECT * FROM prompt_history ORDER BY id DESC")
        ]

