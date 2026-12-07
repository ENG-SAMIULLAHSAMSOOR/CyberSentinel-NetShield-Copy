# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(ROOT / "cybersentinel" / "modules" / "detection_engine")
)

from engine import detect


def login(second):
    return {
        "event_type": "authentication_failure",
        "host": "TEST-HOST",
        "user": "test-user",
        "timestamp": f"2026-01-01T10:00:{second:02d}Z"
    }


class DetectionEngineTests(unittest.TestCase):

    def test_empty_dataset(self):
        self.assertEqual(detect([]), [])

    def test_brute_force_positive(self):
        results = detect([login(i) for i in range(5)])
        self.assertEqual(results[0]["rule_id"], "CS-001")

    def test_brute_force_negative(self):
        self.assertEqual(
            detect([login(i) for i in range(4)]), []
        )

    def test_powershell_positive(self):
        results = detect([{
            "event_type": "process_creation",
            "host": "TEST-HOST",
            "process": "powershell.exe",
            "command_line": "powershell -EncodedCommand TEST"
        }])
        self.assertEqual(results[0]["rule_id"], "CS-002")

    def test_powershell_negative(self):
        self.assertEqual(detect([{
            "event_type": "process_creation",
            "process": "powershell.exe",
            "command_line": "Get-Date"
        }]), [])

    def test_privilege_positive(self):
        results = detect([{
            "event_type": "privilege_change",
            "user": "test-user",
            "unexpected": True
        }])
        self.assertEqual(results[0]["rule_id"], "CS-003")

    def test_privilege_negative(self):
        self.assertEqual(detect([{
            "event_type": "privilege_change",
            "unexpected": False
        }]), [])

    def test_network_discovery_positive(self):
        events = [{
            "event_type": "network_connection",
            "host": "TEST-HOST",
            "destination_ip": "192.0.2.10",
            "destination_port": port,
            "timestamp": "2026-01-01T10:00:00Z"
        } for port in range(1000, 1020)]

        self.assertEqual(
            detect(events)[0]["rule_id"], "CS-004"
        )

    def test_repeated_single_port_negative(self):
        events = [{
            "event_type": "network_connection",
            "host": "TEST-HOST",
            "destination_ip": "192.0.2.10",
            "destination_port": 5353,
            "timestamp": "2026-01-01T10:00:00Z"
        } for _ in range(100)]

        self.assertEqual(detect(events), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
