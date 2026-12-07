# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import sys
import tempfile
import unittest

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(ROOT / "cybersentinel" / "modules" / "detection_engine")
)

from checkpoints import CheckpointStore


class CheckpointTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "checkpoints.db"
        self.store = CheckpointStore(self.path)

        self.event = {
            "host": "TEST-HOST",
            "record_id": "Security:100",
            "event_id": 4625,
            "timestamp": "2026-01-01T10:00:00Z"
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_database_integrity(self):
        self.assertEqual(
            self.store.summary()["integrity"], "ok"
        )

    def test_new_event(self):
        self.assertFalse(
            self.store.is_processed(self.event)
        )

    def test_processed_event(self):
        self.store.mark_processed(self.event)
        self.assertTrue(
            self.store.is_processed(self.event)
        )

    def test_duplicate_prevention(self):
        self.assertTrue(
            self.store.mark_processed(self.event)
        )
        self.assertFalse(
            self.store.mark_processed(self.event)
        )

    def test_persistence(self):
        self.store.mark_processed(self.event)

        reopened = CheckpointStore(self.path)

        self.assertTrue(
            reopened.is_processed(self.event)
        )

    def test_checkpoint_creation(self):
        self.store.set_checkpoint("Security", 100)

        self.assertEqual(
            self.store.get_checkpoint("Security"), 100
        )

    def test_checkpoint_update(self):
        self.store.set_checkpoint("Security", 100)
        self.store.set_checkpoint("Security", 200)

        self.assertEqual(
            self.store.get_checkpoint("Security"), 200
        )

    def test_checkpoint_no_regression(self):
        self.store.set_checkpoint("Security", 200)
        self.store.set_checkpoint("Security", 100)

        self.assertEqual(
            self.store.get_checkpoint("Security"), 200
        )

    def test_invalid_event(self):
        with self.assertRaises(ValueError):
            self.store.mark_processed({})

    def test_invalid_checkpoint(self):
        with self.assertRaises(ValueError):
            self.store.set_checkpoint("Security", -1)

    def test_independent_sources(self):
        self.store.set_checkpoint("Security", 100)
        self.store.set_checkpoint("Sysmon", 500)

        self.assertEqual(
            self.store.get_checkpoint("Security"), 100
        )
        self.assertEqual(
            self.store.get_checkpoint("Sysmon"), 500
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
