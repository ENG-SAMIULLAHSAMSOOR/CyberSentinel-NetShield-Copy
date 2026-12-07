# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import sys
import tempfile
import unittest

from pathlib import Path
from datetime import datetime, timezone, timedelta

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0, str(ROOT / "cybersentinel/modules/live_monitor")
)

from monitor import LiveMonitor


class LiveMonitorTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "live.db"
        self.monitor = LiveMonitor(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def event(self, number, event_id=4625, **changes):

        result = {
            "channel": "Security",
            "record_id": number,
            "event_id": event_id,
            "host": "TEST-HOST",
            "user": "test-user",
            "timestamp": (
                datetime(2026, 1, 1, tzinfo=timezone.utc)
                + timedelta(seconds=number)
            ).isoformat()
        }

        result.update(changes)
        return result

    def test_integrity(self):
        self.assertEqual(
            self.monitor.summary()["integrity"], "ok"
        )

    def test_new_event(self):
        self.assertEqual(
            self.monitor.process([self.event(1)])["accepted"], 1
        )

    def test_duplicate(self):
        event = self.event(1)
        self.monitor.process([event])
        self.assertEqual(
            self.monitor.process([event])["duplicates"], 1
        )

    def test_restart_persistence(self):
        event = self.event(1)
        self.monitor.process([event])
        reopened = LiveMonitor(self.path)
        self.assertEqual(
            reopened.process([event])["duplicates"], 1
        )

    def test_cursor_persistence(self):
        self.monitor.process([], {"Security": 100})
        reopened = LiveMonitor(self.path)
        self.assertEqual(
            reopened.cursors()["Security"], 100
        )

    def test_cursor_no_regression(self):
        self.monitor.process([], {"Security": 100})
        self.monitor.process([], {"Security": 50})
        self.assertEqual(
            self.monitor.cursors()["Security"], 100
        )

    def test_transaction_rollback(self):
        with self.assertRaises(KeyError):
            self.monitor.process(
                [self.event(1), {}],
                {"Security": 100}
            )
        self.assertEqual(
            self.monitor.summary()["events"], 0
        )
        self.assertEqual(self.monitor.cursors(), {})

    def test_brute_force_positive(self):
        result = self.monitor.process([
            self.event(i) for i in range(1, 6)
        ])
        self.assertEqual(result["new_findings"], 1)

    def test_brute_force_negative(self):
        result = self.monitor.process([
            self.event(i) for i in range(1, 5)
        ])
        self.assertEqual(result["new_findings"], 0)

    def test_cross_batch_correlation(self):
        self.monitor.process([
            self.event(i) for i in range(1, 4)
        ])
        result = self.monitor.process([
            self.event(4), self.event(5)
        ])
        self.assertEqual(result["new_findings"], 1)

    def test_distinct_users(self):
        result = self.monitor.process([
            self.event(i, user=f"user-{i}")
            for i in range(1, 6)
        ])
        self.assertEqual(result["new_findings"], 0)

    def test_powershell_positive(self):
        result = self.monitor.process([
            self.event(
                1, 1,
                process="powershell.exe",
                command_line="-EncodedCommand TEST"
            )
        ])
        self.assertEqual(result["new_findings"], 1)

    def test_powershell_negative(self):
        result = self.monitor.process([
            self.event(
                1, 1,
                process="powershell.exe",
                command_line="Get-Date"
            )
        ])
        self.assertEqual(result["new_findings"], 0)

    def test_admin_group_change(self):
        result = self.monitor.process([
            self.event(
                1, 4732,
                target_sid="S-1-5-32-544"
            )
        ])
        self.assertEqual(result["new_findings"], 1)

    def test_other_group_change(self):
        result = self.monitor.process([
            self.event(
                1, 4732,
                target_sid="S-1-5-32-545"
            )
        ])
        self.assertEqual(result["new_findings"], 0)

    def test_network_correlation(self):
        result = self.monitor.process([
            self.event(
                i, 3,
                destination_ip="192.0.2.10",
                destination_port=8000+i
            )
            for i in range(1, 21)
        ])
        self.assertEqual(result["new_findings"], 1)

    def test_same_port_negative(self):
        result = self.monitor.process([
            self.event(
                i, 3,
                destination_ip="192.0.2.10",
                destination_port=443
            )
            for i in range(1, 21)
        ])
        self.assertEqual(result["new_findings"], 0)

    def test_finding_duplicate_prevention(self):
        events = [
            self.event(i) for i in range(1, 6)
        ]
        self.monitor.process(events)
        self.monitor.process(events)
        self.assertEqual(
            self.monitor.summary()["findings"], 1
        )

    def test_invalid_port_rollback(self):
        with self.assertRaises(ValueError):
            self.monitor.process([
                self.event(1, 3, destination_port=70000)
            ])
        self.assertEqual(
            self.monitor.summary()["events"], 0
        )

    def test_no_automatic_response(self):
        self.assertFalse(
            self.monitor.summary()["automatic_response"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
