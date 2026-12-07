# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import sys
import sqlite3
from pathlib import Path

import tempfile
import unittest
from contextlib import closing

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(ROOT / "cybersentinel/modules/live_monitor")
)

from monitor import LiveMonitor, RULES

CASES = [
    ("Security", 1102, "CS-LIVE-005"),
    ("Security", 4719, "CS-LIVE-006"),
    ("Security", 4720, "CS-LIVE-007"),
    ("Security", 4722, "CS-LIVE-008"),
    ("Security", 4724, "CS-LIVE-009"),
    ("Security", 4726, "CS-LIVE-010"),
    ("Security", 4733, "CS-LIVE-011"),
    ("Microsoft-Windows-Sysmon/Operational", 9, "CS-LIVE-012"),
]

def make_event(channel, event_id):
    return {
        "channel": channel,
        "record_id": 1,
        "event_id": event_id,
        "timestamp": "2026-12-05T00:00:00+00:00",
        "host": "isolated-test-host",
        "user": "test-user"
    }

class AdvancedDetectionTests(unittest.TestCase):
    def test_positive(self):
        for channel, event_id, rule_id in CASES:
            with self.subTest(rule=rule_id), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "test.db"
                monitor = LiveMonitor(path)
                result = monitor.process([make_event(channel, event_id)])
                self.assertEqual(result["new_findings"], 1)
                with closing(sqlite3.connect(path)) as db:
                    row = db.execute(
                        "SELECT rule_id, severity, risk_score FROM findings"
                    ).fetchone()
                self.assertEqual(row, (
                    rule_id, RULES[rule_id]["severity"], RULES[rule_id]["risk_score"]
                ))

    def test_wrong_channel(self):
        for channel, event_id, rule_id in CASES:
            with self.subTest(rule=rule_id), tempfile.TemporaryDirectory() as directory:
                monitor = LiveMonitor(Path(directory) / "test.db")
                result = monitor.process([make_event("Unrelated-Test-Channel", event_id)])
                self.assertEqual(result["new_findings"], 0)

    def test_duplicate(self):
        for channel, event_id, rule_id in CASES:
            with self.subTest(rule=rule_id), tempfile.TemporaryDirectory() as directory:
                monitor = LiveMonitor(Path(directory) / "test.db")
                event = make_event(channel, event_id)
                first = monitor.process([event])
                second = monitor.process([event])
                self.assertEqual(first["new_findings"], 1)
                self.assertEqual(second["new_findings"], 0)
                self.assertEqual(second["duplicates"], 1)
                self.assertEqual(monitor.summary()["findings"], 1)
