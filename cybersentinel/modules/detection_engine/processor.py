# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel transactional event processor."""

import json
import hashlib

from contextlib import closing
from datetime import datetime, timezone

from engine import detect
from storage import FindingStore
from checkpoints import CheckpointStore


def now():
    return datetime.now(timezone.utc).isoformat()


class EventProcessor:

    def __init__(self, path=None):
        self.store = FindingStore(path) if path else FindingStore()

        with closing(self.store.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS event_registry (
                    event_key TEXT PRIMARY KEY,
                    processed_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS processing_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    executed_at TEXT NOT NULL,
                    received INTEGER NOT NULL,
                    accepted INTEGER NOT NULL,
                    duplicates INTEGER NOT NULL,
                    findings INTEGER NOT NULL
                );
            """)

    def process(self, events):

        if not isinstance(events, list):
            raise ValueError("Expected an event list")

        accepted = []
        duplicates = 0

        with closing(self.store.connect()) as db, db:

            db.execute("BEGIN IMMEDIATE")

            for original in events:

                event = dict(original)

                key = CheckpointStore.event_key(event)

                result = db.execute("""
                    INSERT OR IGNORE INTO event_registry
                    VALUES (?, ?)
                """, (key, now()))

                if result.rowcount == 0:
                    duplicates += 1
                    continue

                for field in (
                    "process", "command_line", "host", "user"
                ):
                    event[field] = event.get(field) or ""

                accepted.append(event)

            findings = detect(accepted)

            for finding in findings:

                payload = json.dumps(
                    finding, sort_keys=True
                )

                fingerprint = hashlib.sha256(
                    payload.encode("utf-8")
                ).hexdigest()

                db.execute("""
                    INSERT INTO findings (
                        fingerprint, rule_id, severity,
                        risk_score, entity, payload,
                        first_seen, last_seen
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(fingerprint) DO UPDATE SET
                        last_seen=excluded.last_seen,
                        occurrences=occurrences+1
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

            db.execute("""
                INSERT INTO processing_history (
                    executed_at, received, accepted,
                    duplicates, findings
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                now(),
                len(events),
                len(accepted),
                duplicates,
                len(findings)
            ))

        return {
            "received": len(events),
            "accepted": len(accepted),
            "duplicates": duplicates,
            "findings": len(findings),
            "automatic_response": False
        }

    def summary(self):

        with closing(self.store.connect()) as db:

            return {
                "integrity": db.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],

                "registered_events": db.execute(
                    "SELECT COUNT(*) FROM event_registry"
                ).fetchone()[0],

                "processing_runs": db.execute(
                    "SELECT COUNT(*) FROM processing_history"
                ).fetchone()[0]
            }
