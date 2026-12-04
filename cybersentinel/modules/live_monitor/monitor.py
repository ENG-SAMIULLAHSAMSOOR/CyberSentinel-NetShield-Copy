"""CyberSentinel live monitoring and correlation engine."""

import json
import hashlib
import sqlite3

from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]
DATABASE = ROOT / "cybersentinel/data/live-monitor.db"

RULES = {
    "CS-LIVE-001": {
        "title": "Repeated authentication failures",
        "severity": "high",
        "risk_score": 75,
        "mitre": "T1110"
    },
    "CS-LIVE-002": {
        "title": "Suspicious PowerShell indicators",
        "severity": "high",
        "risk_score": 80,
        "mitre": "T1059.001"
    },
    "CS-LIVE-003": {
        "title": "Local administrators membership change",
        "severity": "high",
        "risk_score": 85,
        "mitre": "T1098"
    },
    "CS-LIVE-004": {
        "title": "Potential network service discovery",
        "severity": "medium",
        "risk_score": 60,
        "mitre": "T1046"
    }
}


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True).encode()
    ).hexdigest()


def event_time(value):
    result = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )
    if result.tzinfo is None:
        raise ValueError("Timestamp must include timezone")
    return result.timestamp()


class LiveMonitor:

    def __init__(self, path=DATABASE):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    event_key TEXT PRIMARY KEY,
                    channel TEXT NOT NULL,
                    record_id INTEGER NOT NULL,
                    event_id INTEGER NOT NULL,
                    event_time REAL NOT NULL,
                    host TEXT NOT NULL,
                    username TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    port INTEGER,
                    indicators TEXT NOT NULL,
                    group_sid TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    fingerprint TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cursors (
                    channel TEXT PRIMARY KEY,
                    record_id INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    executed_at TEXT NOT NULL,
                    received INTEGER NOT NULL,
                    accepted INTEGER NOT NULL,
                    duplicates INTEGER NOT NULL,
                    findings INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_auth
                ON events(event_id, host, username, event_time);

                CREATE INDEX IF NOT EXISTS idx_events_network
                ON events(event_id, host, destination, event_time);

                CREATE INDEX IF NOT EXISTS idx_events_time
                ON events(event_time);
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def cursors(self):
        with closing(self.connect()) as db:
            return {
                row["channel"]: row["record_id"]
                for row in db.execute("SELECT * FROM cursors")
            }

    def process(self, events, cursors=None):

        if not isinstance(events, list):
            raise ValueError("Expected event array")

        accepted = []
        duplicates = 0
        generated = 0

        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")

            for event in events:

                channel = str(event["channel"])
                record_id = int(event["record_id"])
                event_id = int(event["event_id"])
                host = str(event["host"]).lower()
                timestamp = event_time(event["timestamp"])

                if not channel or not host or record_id < 1:
                    raise ValueError("Invalid event identity")

                key = digest([
                    channel, host, record_id,
                    event_id, timestamp
                ])

                username = str(
                    event.get("user") or ""
                ).lower()

                destination = str(
                    event.get("destination_ip") or ""
                )

                port = event.get("destination_port")

                if port not in (None, ""):
                    port = int(port)
                    if not 0 <= port <= 65535:
                        raise ValueError("Invalid port")
                else:
                    port = None

                process = str(
                    event.get("process") or ""
                ).lower()

                command = str(
                    event.get("command_line") or ""
                ).lower()

                indicators = []

                if process in ("powershell.exe", "pwsh.exe"):
                    indicators = [
                        value for value in (
                            "-encodedcommand",
                            "frombase64string",
                            "downloadstring",
                            "invoke-expression"
                        )
                        if value in command
                    ]

                group_sid = str(
                    event.get("target_sid") or ""
                )

                result = db.execute("""
                    INSERT OR IGNORE INTO events
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    key, channel, record_id,
                    event_id, timestamp, host,
                    username, destination, port,
                    json.dumps(indicators), group_sid
                ))

                if result.rowcount == 0:
                    duplicates += 1
                else:
                    accepted.append(key)

            for key in accepted:

                row = db.execute(
                    "SELECT * FROM events WHERE event_key=?",
                    (key,)
                ).fetchone()

                matches = self.correlate(db, row)

                for rule_id, evidence in matches:

                    fingerprint = digest([
                        rule_id, sorted(evidence)
                    ])

                    payload = {
                        "rule_id": rule_id,
                        **RULES[rule_id],
                        "host": row["host"],
                        "evidence_event_keys": evidence,
                        "status": "requires_review",
                        "automatic_response": False
                    }

                    result = db.execute("""
                        INSERT OR IGNORE INTO findings
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        fingerprint,
                        rule_id,
                        RULES[rule_id]["severity"],
                        RULES[rule_id]["risk_score"],
                        json.dumps(payload),
                        now(),
                        "requires_review"
                    ))

                    generated += result.rowcount

            for channel, position in (cursors or {}).items():

                position = int(position)

                if position < 0:
                    raise ValueError("Invalid cursor")

                db.execute("""
                    INSERT INTO cursors VALUES (?, ?)
                    ON CONFLICT(channel) DO UPDATE SET
                    record_id=excluded.record_id
                    WHERE excluded.record_id >= cursors.record_id
                """, (channel, position))

            db.execute("""
                INSERT INTO runs (
                    executed_at, received,
                    accepted, duplicates, findings
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                now(), len(events), len(accepted),
                duplicates, generated
            ))

        return {
            "received": len(events),
            "accepted": len(accepted),
            "duplicates": duplicates,
            "new_findings": generated
        }

    def correlate(self, db, event):

        matches = []
        t = event["event_time"]
        host = event["host"]
        key = event["event_key"]

        if event["event_id"] == 4625 and event["username"]:

            rows = db.execute("""
                SELECT event_key FROM events
                WHERE event_id=4625
                AND host=? AND username=?
                AND event_time BETWEEN ? AND ?
                ORDER BY event_time, event_key
            """, (
                host, event["username"], t-300, t
            )).fetchall()

            if len(rows) >= 5:
                matches.append((
                    "CS-LIVE-001",
                    [r["event_key"] for r in rows]
                ))

        if event["event_id"] == 1:
            if json.loads(event["indicators"]):
                matches.append(("CS-LIVE-002", [key]))

        if event["event_id"] == 4732:
            if event["group_sid"] == "S-1-5-32-544":
                matches.append(("CS-LIVE-003", [key]))

        if event["event_id"] == 3 and event["destination"]:

            distinct_ports = db.execute("""
                SELECT COUNT(DISTINCT port)
                FROM events
                WHERE event_id=3 AND host=?
                AND destination=?
                AND event_time BETWEEN ? AND ?
                AND port IS NOT NULL
            """, (
                host, event["destination"], t-60, t
            )).fetchone()[0]

            if distinct_ports < 20:
                return matches

            rows = db.execute("""
                SELECT event_key, port FROM events
                WHERE event_id=3 AND host=?
                AND destination=?
                AND event_time BETWEEN ? AND ?
                AND port IS NOT NULL
            """, (
                host, event["destination"], t-60, t
            )).fetchall()

            if len({r["port"] for r in rows}) >= 20:
                matches.append((
                    "CS-LIVE-004",
                    [r["event_key"] for r in rows]
                ))

        return matches

    def summary(self):

        with closing(self.connect()) as db:

            counts = {
                table: db.execute(
                    f"SELECT COUNT(*) FROM {table}"
                ).fetchone()[0]
                for table in (
                    "events", "findings", "cursors", "runs"
                )
            }

            counts["integrity"] = db.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]

            counts["severity_distribution"] = {
                row["severity"]: row["total"]
                for row in db.execute("""
                    SELECT severity, COUNT(*) AS total
                    FROM findings GROUP BY severity
                """)
            }

            counts["automatic_response"] = False

            return counts
