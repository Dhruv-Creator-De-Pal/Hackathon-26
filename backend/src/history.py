"""Persistence for completed email analysis summaries."""

from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3


PROJECT_ROOT = Path(__file__).resolve().parents[2]
HISTORY_DATABASE_PATH = Path(
    os.environ.get(
        "EMAILS_HISTORY_DB",
        str(PROJECT_ROOT / "emails_history.db"),
    )
)


def _connect():
    HISTORY_DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(HISTORY_DATABASE_PATH, timeout=30)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS email_history "
        "(id TEXT PRIMARY KEY, source TEXT NOT NULL, created_at TEXT NOT NULL, "
        "result_json TEXT NOT NULL)"
    )
    return connection


def save_history(result, source):
    """Save a JSON-safe analysis summary without raw message content."""
    created_at = datetime.now(timezone.utc).isoformat()
    result_json = json.dumps(result, ensure_ascii=False, allow_nan=False)
    with closing(_connect()) as connection:
        connection.execute(
            "INSERT OR REPLACE INTO email_history (id, source, created_at, result_json) "
            "VALUES (?, ?, ?, ?)",
            (result["id"], source, created_at, result_json),
        )
        connection.commit()


def get_history(limit):
    """Return recent saved email analysis summaries."""
    with closing(_connect()) as connection:
        rows = connection.execute(
            "SELECT result_json FROM email_history "
            "ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [json.loads(row[0]) for row in rows]
