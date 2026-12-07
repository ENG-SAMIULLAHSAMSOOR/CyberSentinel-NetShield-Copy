# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel persistent event checkpoints."""

import sqlite3
import json
import hashlib

from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]
DATABASE = ROOT / "cybersentinel" / "data" / "checkpoints.db"


class CheckpointStore:

    def __init__(self, path=DATABASE):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS processed_events (
                    event_key TEXT PRIMARY KEY,
                    processed_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS checkpoints (
                    source TEXT PRIMARY KEY,
                    position INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
            """)

    def connect(self):
        return sqlite3.connect(self.path, timeout=10)

    @staticmethod
    def now():
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def event_key(event):
        required = ("host", "record_id", "timestamp")

        if any(not event.get(k) for k in required):
            raise ValueError("Missing event identity fields")

        identity = {
            "host": event["host"],
            "record_id": event["record_id"],
            "timestamp": event["timestamp"],
            "event_id": event.get("event_id")
        }

        return hashlib.sha256(
            json.dumps(identity, sort_keys=True).encode()
        ).hexdigest()

    def is_processed(self, event):
        key = self.event_key(event)

        with closing(self.connect()) as db:
            return db.execute(
                "SELECT 1 FROM processed_events WHERE event_key=?",
                (key,)
            ).fetchone() is not None

    def mark_processed(self, event):
        key = self.event_key(event)

        with closing(self.connect()) as db, db:
            result = db.execute("""
                INSERT OR IGNORE INTO processed_events
                VALUES (?, ?)
            """, (key, self.now()))

            return result.rowcount == 1

    def set_checkpoint(self, source, position):
        if not source or position < 0:
            raise ValueError("Invalid checkpoint")

        with closing(self.connect()) as db, db:
            db.execute("""
                INSERT INTO checkpoints
                VALUES (?, ?, ?)
                ON CONFLICT(source) DO UPDATE SET
                    position=excluded.position,
                    updated_at=excluded.updated_at
                WHERE excluded.position >= checkpoints.position
            """, (source, position, self.now()))

    def get_checkpoint(self, source):
        with closing(self.connect()) as db:
            row = db.execute(
                "SELECT position FROM checkpoints WHERE source=?",
                (source,)
            ).fetchone()

            return row[0] if row else None

    def summary(self):
        with closing(self.connect()) as db:
            return {
                "integrity": db.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "processed_events": db.execute(
                    "SELECT COUNT(*) FROM processed_events"
                ).fetchone()[0],
                "checkpoints": db.execute(
                    "SELECT COUNT(*) FROM checkpoints"
                ).fetchone()[0]
            }
