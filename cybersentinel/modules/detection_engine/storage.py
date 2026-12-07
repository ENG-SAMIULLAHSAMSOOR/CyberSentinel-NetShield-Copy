# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel Persistent Detection Storage v0.1.0."""

import json
import sqlite3
from contextlib import closing
import hashlib
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]
DATABASE = ROOT / "cybersentinel" / "data" / "findings.db"


def now():
    return datetime.now(timezone.utc).isoformat()


class FindingStore:

    def __init__(self, path=DATABASE):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self):
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")

            db.executescript("""
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    entity TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    occurrences INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'requires_review'
                );

                CREATE TABLE IF NOT EXISTS detection_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    executed_at TEXT NOT NULL,
                    events_processed INTEGER NOT NULL,
                    findings_count INTEGER NOT NULL,
                    status TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_severity
                ON findings(severity);

                CREATE INDEX IF NOT EXISTS idx_rule
                ON findings(rule_id);
            """)

    def save_finding(self, finding):
        payload = json.dumps(finding, sort_keys=True)

        fingerprint = hashlib.sha256(
            payload.encode("utf-8")
        ).hexdigest()

        with closing(self.connect()) as db, db:
            db.execute("""
                INSERT INTO findings (
                    fingerprint, rule_id, severity,
                    risk_score, entity, payload,
                    first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    occurrences = occurrences + 1
            """, (
                fingerprint,
                finding["rule_id"],
                finding["severity"],
                finding["risk_score"],
                finding["entity"],
                payload,
                now(),
                now()
            ))

        return fingerprint

    def record_run(self, events, findings, status="success"):
        with closing(self.connect()) as db, db:
            db.execute("""
                INSERT INTO detection_runs (
                    executed_at, events_processed,
                    findings_count, status
                )
                VALUES (?, ?, ?, ?)
            """, (now(), events, findings, status))

    def summary(self):
        with closing(self.connect()) as db, db:
            return {
                "database_integrity":
                    db.execute(
                        "PRAGMA integrity_check"
                    ).fetchone()[0],

                "unique_findings":
                    db.execute(
                        "SELECT COUNT(*) FROM findings"
                    ).fetchone()[0],

                "detection_runs":
                    db.execute(
                        "SELECT COUNT(*) FROM detection_runs"
                    ).fetchone()[0],

                "total_events_processed":
                    db.execute(
                        """SELECT COALESCE(
                        SUM(events_processed), 0)
                        FROM detection_runs"""
                    ).fetchone()[0]
            }

