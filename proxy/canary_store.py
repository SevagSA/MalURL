import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = "/data/canaries.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS canaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            canary TEXT NOT NULL UNIQUE,
            username TEXT,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'issued'
        )
        """
    )

    conn.commit()
    conn.close()


def save_canary(canary, username, url, domain):
    conn = sqlite3.connect(DB_PATH)

    conn.execute(
        """
        INSERT INTO canaries (
            canary,
            username,
            url,
            domain,
            created_at,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            canary,
            username,
            url,
            domain,
            datetime.now(timezone.utc).isoformat(),
            "issued",
        ),
    )

    conn.commit()
    conn.close()