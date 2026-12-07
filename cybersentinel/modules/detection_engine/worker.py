# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel Detection Worker v0.1.0."""

import argparse
import hashlib
import json
import sqlite3
import time

from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

from engine import detect
from storage import FindingStore

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "cybersentinel" / "research_evidence"
SOURCE = EVIDENCE / "normalized-windows-events.json"
HEALTH = EVIDENCE / "worker-health.json"
DATABASE = ROOT / "cybersentinel" / "data" / "findings.db"


def now():
    return datetime.now(timezone.utc).isoformat()


def write_health(report):
    temporary = HEALTH.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )
    temporary.replace(HEALTH)


def process_batch():
    raw = SOURCE.read_bytes()
    batch_id = hashlib.sha256(raw).hexdigest()

    events = json.loads(raw.decode("utf-8-sig"))

    if not isinstance(events, list):
        raise ValueError("Expected an event array")

    for event in events:
        for field in (
            "process", "command_line", "host", "user"
        ):
            event[field] = event.get(field) or ""

    store = FindingStore(DATABASE)

    with closing(store.connect()) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS worker_batches (
                batch_id TEXT PRIMARY KEY,
                processed_at TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                finding_count INTEGER NOT NULL
            )
        """)

        db.execute("BEGIN IMMEDIATE")

        existing = db.execute(
            "SELECT 1 FROM worker_batches WHERE batch_id=?",
            (batch_id,)
        ).fetchone()

        if existing:
            return {
                "status": "duplicate_batch_skipped",
                "events_processed": 0,
                "findings_count": 0
            }

        findings = detect(events)

        for finding in findings:
            payload = json.dumps(finding, sort_keys=True)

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
            INSERT INTO worker_batches
            VALUES (?, ?, ?, ?)
        """, (
            batch_id,
            now(),
            len(events),
            len(findings)
        ))

    return {
        "status": "success",
        "events_processed": len(events),
        "findings_count": len(findings)
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--once", action="store_true"
    )

    parser.add_argument(
        "--interval", type=int, default=30
    )

    args = parser.parse_args()

    if args.interval < 5:
        parser.error("Minimum interval is 5 seconds")

    while True:
        try:
            result = process_batch()

            report = {
                "module": "CyberSentinel Detection Worker",
                "version": "0.1.0",
                "timestamp": now(),
                "mode": "dataset_monitor",
                **result,
                "automatic_response": False
            }

            write_health(report)
            print(json.dumps(report, indent=4), flush=True)

        except Exception as error:
            write_health({
                "status": "error",
                "timestamp": now(),
                "error_type": type(error).__name__
            })

            if args.once:
                raise

        if args.once:
            break

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
