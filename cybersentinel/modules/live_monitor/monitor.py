# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel live monitoring and correlation engine."""

import json
import hashlib
import sqlite3
import ntpath
import ipaddress
import time

if __package__:
    from .soc_operations import SCHEMA, record_intel_match
else:
    from soc_operations import SCHEMA, record_intel_match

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


RULES.update({'CS-LIVE-005': {'title': 'Security audit log cleared', 'severity': 'high', 'risk_score': 85, 'mitre': 'T1070.001'}, 'CS-LIVE-006': {'title': 'Audit policy changed', 'severity': 'medium', 'risk_score': 60, 'mitre': 'T1562.002'}, 'CS-LIVE-007': {'title': 'User account created', 'severity': 'medium', 'risk_score': 55, 'mitre': 'T1136.001'}, 'CS-LIVE-008': {'title': 'User account enabled', 'severity': 'medium', 'risk_score': 50, 'mitre': 'T1098'}, 'CS-LIVE-009': {'title': 'Account password reset attempted', 'severity': 'medium', 'risk_score': 55, 'mitre': 'T1098'}, 'CS-LIVE-010': {'title': 'User account deleted', 'severity': 'medium', 'risk_score': 55, 'mitre': 'T1531'}, 'CS-LIVE-011': {'title': 'Security group member removed', 'severity': 'medium', 'risk_score': 50, 'mitre': 'T1531'}, 'CS-LIVE-012': {'title': 'Raw disk access observed', 'severity': 'medium', 'risk_score': 60, 'mitre': ''}})

ADVANCED_EVENT_RULES = {('Security', 1102): 'CS-LIVE-005', ('Security', 4719): 'CS-LIVE-006', ('Security', 4720): 'CS-LIVE-007', ('Security', 4722): 'CS-LIVE-008', ('Security', 4724): 'CS-LIVE-009', ('Security', 4726): 'CS-LIVE-010', ('Security', 4733): 'CS-LIVE-011', ('Microsoft-Windows-Sysmon/Operational', 9): 'CS-LIVE-012'}

RULES["CS-LIVE-013"] = {
    "title": "Repeated connection to a previously unobserved public IPv4 destination",
    "severity": "medium",
    "risk_score": 55,
    "mitre": ""
}

RULES["CS-LIVE-014"] = {
    "title": "Destination matches a locally managed threat indicator",
    "severity": "medium", "risk_score": 60, "mitre": ""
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

                CREATE TABLE IF NOT EXISTS event_context (
                    event_key TEXT PRIMARY KEY,
                    process_name TEXT NOT NULL,
                    image_path TEXT NOT NULL,
                    process_id TEXT NOT NULL,
                    device TEXT NOT NULL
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

                CREATE INDEX IF NOT EXISTS idx_behavior_baseline
                ON events(event_id, host, event_time, destination);

                CREATE INDEX IF NOT EXISTS idx_events_time
                ON events(event_time);
            """)
            db.executescript(SCHEMA)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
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
                    if channel == "Microsoft-Windows-Sysmon/Operational" and event_id == 9:
                        db.execute("""
                            INSERT INTO event_context VALUES (?, ?, ?, ?, ?)
                        """, (
                            key, process,
                            str(event.get("image_path") or "")[:1024],
                            str(event.get("process_id") or "")[:32],
                            str(event.get("device") or "")[:1024]
                        ))

            intel_clock = time.time()
            for key in accepted:

                row = db.execute(
                    "SELECT * FROM events WHERE event_key=?",
                    (key,)
                ).fetchone()

                if row["channel"] == "Microsoft-Windows-Sysmon/Operational" and row["event_id"] == 3:
                    generated += self.record_novel_destination(db, row)
                    generated += record_intel_match(db, row, RULES["CS-LIVE-014"], intel_clock)

                matches = self.correlate(db, row)

                for rule_id, evidence in matches:

                    if rule_id == "CS-LIVE-012":
                        generated += self.record_raw_disk(db, row, evidence)
                        continue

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

    def record_novel_destination(self, db, event):
        """Detect repeated connections to a new public IP against recent observed history."""
        channel = "Microsoft-Windows-Sysmon/Operational"
        rule_id = "CS-LIVE-013"
        host, destination, t = event["host"], event["destination"], event["event_time"]
        try:
            address = ipaddress.ip_address(destination)
        except ValueError:
            return 0
        if address.version != 4 or str(address) != destination or not address.is_global or address.is_multicast:
            return 0
        bucket_start = int(t // 300) * 300
        baseline_start = bucket_start - 86400
        known = db.execute("""
            SELECT 1 FROM events WHERE event_id=3 AND host=? AND destination=?
            AND channel=? AND event_time>=? AND event_time<? LIMIT 1
        """, (host, destination, channel, baseline_start, bucket_start)).fetchone()
        if known:
            return 0
        recent = db.execute("""
            SELECT event_key, event_time FROM events
            WHERE event_id=3 AND host=? AND destination=? AND channel=?
            AND event_time>=? AND event_time<=?
            ORDER BY event_time, event_key
        """, (host, destination, channel, bucket_start, t)).fetchall()
        if len(recent) < 5:
            return 0
        baseline = db.execute("""
            SELECT COUNT(*) AS n, COUNT(DISTINCT destination) AS destinations,
                   MIN(event_time) AS first, MAX(event_time) AS last
            FROM events WHERE event_id=3 AND host=? AND channel=?
            AND destination<>'' AND event_time>=? AND event_time<?
        """, (host, channel, baseline_start, bucket_start)).fetchone()
        if (baseline["n"] < 100 or baseline["destinations"] < 5
                or baseline["last"] - baseline["first"] < 3600):
            return 0
        fingerprint = digest(["network-novelty-v1", rule_id, host, destination, bucket_start])
        keys = [r["event_key"] for r in recent]
        payload = {
            "rule_id": rule_id, **RULES[rule_id], "host": host,
            "destination_ip": destination,
            "evidence_event_keys": keys,
            "status": "requires_review", "automatic_response": False,
            "risk_model": "network-novelty-v1",
            "risk_reasons": [
                "At least five observations of a public IPv4 destination in a five-minute bucket.",
                "No exact destination match in the preceding 24-hour observed window.",
                "Baseline contains at least 100 network events, five distinct destinations, and one hour of observed activity.",
                "Novel connections may be legitimate; no maliciousness or reputation determination is implied."
            ],
            "baseline_event_count": baseline["n"],
            "baseline_distinct_destinations": baseline["destinations"],
            "baseline_observed_span_seconds": baseline["last"] - baseline["first"],
            "baseline_window_seconds": 86400,
            "aggregation_window_seconds": 300,
            "occurrence_count": len(keys),
            "first_seen": recent[0]["event_time"], "last_seen": recent[-1]["event_time"]
        }
        existing = db.execute(
            "SELECT payload,status FROM findings WHERE fingerprint=?", (fingerprint,)
        ).fetchone()
        if existing:
            old = json.loads(existing["payload"])
            merged = sorted(set(old["evidence_event_keys"]) | set(keys))
            old.update(evidence_event_keys=merged, occurrence_count=len(merged),
                       first_seen=min(old["first_seen"], payload["first_seen"]),
                       last_seen=max(old["last_seen"], payload["last_seen"]),
                       status=existing["status"])
            db.execute("UPDATE findings SET payload=? WHERE fingerprint=?",
                       (json.dumps(old), fingerprint))
            return 0
        db.execute("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (fingerprint, rule_id, payload["severity"], payload["risk_score"],
                    json.dumps(payload), now(), "requires_review"))
        return 1

    def record_raw_disk(self, db, event, evidence):
        """Triage observed access; never suppress events or infer verified identity."""
        rule_id = "CS-LIVE-012"
        context = db.execute(
            "SELECT * FROM event_context WHERE event_key=?",
            (event["event_key"],)
        ).fetchone()
        path = ntpath.normcase(ntpath.normpath(context["image_path"])) if (
            context and context["image_path"]
        ) else ""
        name = context["process_name"] if context else ""
        pid = context["process_id"] if context else ""
        device = context["device"].lower() if context else ""
        score = 60
        reason = "Raw disk access observed; process context incomplete or unclassified."
        if path == "system" and name == "system" and pid == "4":
            score = 30
            reason = "Reported System image and PID 4; lower triage priority, identity not independently verified."
        elif path == r"c:\windows\system32\svchost.exe" and name == "svchost.exe":
            score = 40
            reason = "Reported Windows system path; lower triage priority, signature and identity not verified."
        elif any(part in path for part in (
            "\\users\\", "\\appdata\\", "\\temp\\"
        )):
            score = 75
            reason = "Reported image in a potentially user-writable location; investigate provenance."
        severity = "high" if score >= 75 else "low" if score < 50 else "medium"
        # Group only contextual observations with a device. Unknown observations remain separate.
        bucket = int(event["event_time"] // 300)
        grouped = bool(path and name and device and pid and ntpath.basename(path) == name)
        fingerprint = digest(
            ["raw-disk-v2", rule_id, event["host"], path, name, device, pid, bucket]
            if grouped else [rule_id, sorted(evidence)]
        )
        payload = {
            "rule_id": rule_id, **RULES[rule_id],
            "severity": severity, "risk_score": score,
            "host": event["host"], "evidence_event_keys": evidence,
            "status": "requires_review", "automatic_response": False,
            "risk_reasons": [reason], "risk_model": "raw-disk-v2",
            "identity_verified": False,
            "process_name": name,
            "image_path": context["image_path"] if context else "",
            "process_id": pid, "device": device,
            "occurrence_count": len(evidence),
            "first_seen": event["event_time"], "last_seen": event["event_time"],
            "aggregation_window_seconds": 300 if grouped else 0
        }
        existing = db.execute(
            "SELECT * FROM findings WHERE fingerprint=?", (fingerprint,)
        ).fetchone()
        if existing:
            # Legacy findings never share the versioned aggregate identity.
            if not grouped:
                return 0
            old = json.loads(existing["payload"])
            keys = sorted(set(old["evidence_event_keys"]) | set(evidence))
            old["evidence_event_keys"] = keys
            old["occurrence_count"] = len(keys)
            old["first_seen"] = min(old["first_seen"], event["event_time"])
            old["last_seen"] = max(old["last_seen"], event["event_time"])
            if score > existing["risk_score"]:
                old["severity"], old["risk_score"] = severity, score
            old["risk_reasons"] = sorted(set(old["risk_reasons"]) | {reason})
            old["status"] = existing["status"]
            db.execute("""
                UPDATE findings SET severity=?, risk_score=?, payload=?
                WHERE fingerprint=?
            """, (old["severity"], old["risk_score"], json.dumps(old), fingerprint))
            return 0
        db.execute("""
            INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (fingerprint, rule_id, severity, score, json.dumps(payload), now(),
              "requires_review"))
        return 1

    def correlate(self, db, event):

        matches = []
        t = event["event_time"]
        host = event["host"]
        key = event["event_key"]

        advanced_rule = ADVANCED_EVENT_RULES.get(
            (event["channel"], event["event_id"])
        )

        if advanced_rule:
            matches.append((advanced_rule, [key]))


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
