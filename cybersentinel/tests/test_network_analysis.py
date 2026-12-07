# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import csv
import os
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "cybersentinel" / "research_evidence"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "network_analysis"

class NetworkAnalysisTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Public synthetic fixture fallback (not captured network evidence).
        names = ("network-baseline.csv", "network-analysis-report.json")
        use_private = os.environ.get("CYBERSENTINEL_NETWORK_EVIDENCE") == "1"
        if use_private and not all((EVIDENCE / name).is_file() for name in names):
            raise FileNotFoundError("Incomplete private research evidence pair")
        folder = EVIDENCE if use_private else FIXTURES
        cls.dataset_source = "private local evidence" if use_private else "synthetic fixture"
        print("Network analysis validation source:", cls.dataset_source)
        with (folder / names[0]).open(encoding="utf-8-sig") as f:
            cls.events = list(csv.DictReader(f))

        with (folder / names[1]).open(encoding="utf-8-sig") as f:
            cls.report = json.load(f)

    def test_dataset_not_empty(self):
        self.assertGreater(len(self.events), 0)

    def test_event_count(self):
        self.assertEqual(
            len(self.events),
            self.report["total_events"]
        )

    def test_category_totals(self):
        self.assertEqual(
            sum(self.report["categories"].values()),
            len(self.events)
        )

    def test_unique_record_ids(self):
        ids = [event["RecordID"] for event in self.events]
        self.assertEqual(len(ids), len(set(ids)))

    def test_required_fields(self):
        required = {
            "RecordID", "Time", "Process",
            "Protocol", "DestinationIP", "DestinationPort"
        }
        self.assertTrue(required.issubset(self.events[0]))

    def test_no_automatic_blocking(self):
        self.assertFalse(self.report["automatic_blocking"])

    def test_offline_mode(self):
        self.assertEqual(self.report["mode"], "offline_analysis")

    def test_process_counts(self):
        self.assertLessEqual(
            sum(count for _, count in self.report["top_processes"]),
            len(self.events)
        )

    def test_valid_category_names(self):
        allowed = {
            "invalid_destination",
            "mdns_multicast_candidate",
            "udp_5353_requires_review",
            "other_network_activity"
        }
        self.assertTrue(
            set(self.report["categories"]).issubset(allowed)
        )

if __name__ == "__main__":
    unittest.main(verbosity=2)
