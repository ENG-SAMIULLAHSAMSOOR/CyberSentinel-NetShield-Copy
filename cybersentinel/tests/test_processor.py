# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(ROOT / "cybersentinel" / "modules" / "detection_engine")
)

from processor import EventProcessor


class ProcessorTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "processor.db"
        self.processor = EventProcessor(self.path)

        self.event = {
            "host": "TEST-HOST",
            "record_id": "Security:100",
            "event_id": 4624,
            "timestamp": "2026-01-01T10:00:00Z",
            "event_type": "authentication_success",
            "user": "test-user"
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_integrity(self):
        self.assertEqual(
            self.processor.summary()["integrity"], "ok"
        )

    def test_empty_batch(self):
        result = self.processor.process([])
        self.assertEqual(result["accepted"], 0)

    def test_new_event(self):
        result = self.processor.process([self.event])
        self.assertEqual(result["accepted"], 1)

    def test_duplicate_event(self):
        self.processor.process([self.event])
        result = self.processor.process([self.event])
        self.assertEqual(result["duplicates"], 1)

    def test_duplicate_within_batch(self):
        result = self.processor.process(
            [self.event, self.event]
        )
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["duplicates"], 1)

    def test_restart_persistence(self):
        self.processor.process([self.event])
        reopened = EventProcessor(self.path)
        result = reopened.process([self.event])
        self.assertEqual(result["duplicates"], 1)

    def test_invalid_event(self):
        with self.assertRaises(ValueError):
            self.processor.process([{}])

    def test_transaction_rollback(self):
        with self.assertRaises(ValueError):
            self.processor.process([self.event, {}])

        self.assertEqual(
            self.processor.summary()["registered_events"], 0
        )

    def test_detection_failure_rollback(self):
        with patch(
            "processor.detect",
            side_effect=RuntimeError("Test failure")
        ):
            with self.assertRaises(RuntimeError):
                self.processor.process([self.event])

        self.assertEqual(
            self.processor.summary()["registered_events"], 0
        )

    def test_history(self):
        self.processor.process([self.event])
        self.assertEqual(
            self.processor.summary()["processing_runs"], 1
        )

    def test_no_automatic_response(self):
        result = self.processor.process([self.event])
        self.assertFalse(result["automatic_response"])

    def test_distinct_events(self):
        second = dict(self.event)
        second["record_id"] = "Security:101"

        result = self.processor.process(
            [self.event, second]
        )

        self.assertEqual(result["accepted"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
