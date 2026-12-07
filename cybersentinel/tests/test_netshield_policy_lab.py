# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import tempfile
import unittest
import json
from pathlib import Path
from test_netshield import server

class PolicyLabTests(unittest.TestCase):
    def test_real_report_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"proof.json"
            payload={"schema":1,"status":"validated","cleanup":"removed","active_rule_verified":True,"phases":[{"phase":"baseline","result":"connected"},{"phase":"rule_enabled","result":"not_connected"},{"phase":"rule_removed","result":"connected"}]}
            p.write_text(json.dumps(payload),encoding="utf-8")
            self.assertEqual(server.read_policy_lab(p)["evidence"],payload)
    def test_missing_or_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"proof.json"
            self.assertEqual(server.read_policy_lab(p)["status"],"unavailable")
            p.write_text('{"status":"validated"}',encoding="utf-8")
            self.assertEqual(server.read_policy_lab(p)["status"],"unavailable")
    def test_incomplete_validation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"proof.json"
            p.write_text('{"schema":1,"status":"validated","phases":[]}',encoding="utf-8")
            self.assertEqual(server.read_policy_lab(p)["status"],"unavailable")
    def test_oversized(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"proof.json"
            p.write_bytes(b"X"*262145)
            self.assertEqual(server.read_policy_lab(p)["status"],"unavailable")
