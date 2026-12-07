# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(ROOT / "cybersentinel" / "modules" / "detection_engine")
)

from storage import FindingStore


class StorageTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = FindingStore(
            Path(self.temp.name) / "test.db"
        )

        self.finding = {
            "rule_id": "CS-001",
            "severity": "high",
            "risk_score": 75,
            "entity": "TEST-HOST",
            "evidence": {"failed_attempts": 5}
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_database_integrity(self):
        self.assertEqual(
            self.store.summary()["database_integrity"], "ok"
        )

    def test_empty_database(self):
        self.assertEqual(
            self.store.summary()["unique_findings"], 0
        )

    def test_save_finding(self):
        self.store.save_finding(self.finding)
        self.assertEqual(
            self.store.summary()["unique_findings"], 1
        )

    def test_duplicate_prevention(self):
        self.store.save_finding(self.finding)
        self.store.save_finding(self.finding)

        self.assertEqual(
            self.store.summary()["unique_findings"], 1
        )

    def test_occurrence_tracking(self):
        self.store.save_finding(self.finding)
        self.store.save_finding(self.finding)

        with closing(self.store.connect()) as db, db:
            count = db.execute(
                "SELECT occurrences FROM findings"
            ).fetchone()[0]

        self.assertEqual(count, 2)

    def test_detection_run(self):
        self.store.record_run(505, 0)
        self.assertEqual(
            self.store.summary()["detection_runs"], 1
        )

    def test_event_count_tracking(self):
        self.store.record_run(200, 0)
        self.store.record_run(300, 0)

        self.assertEqual(
            self.store.summary()["total_events_processed"], 500
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

