# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "cybersentinel/modules/live_monitor"))
from monitor import LiveMonitor

class BehavioralTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "test.db"
        self.monitor = LiveMonitor(self.db)
        self.base = datetime(2026,1,2,tzinfo=timezone.utc)
    def tearDown(self):
        self.temp.cleanup()
    def event(self, n, seconds, ip="8.8.4.4", **kw):
        data = dict(channel="Microsoft-Windows-Sysmon/Operational", event_id=3,
                    record_id=n, host="test-host", timestamp=(self.base+timedelta(seconds=seconds)).isoformat(),
                    destination_ip=ip, destination_port=443)
        data.update(kw)
        return data
    def baseline(self, count=100, host="test-host", distinct=5, span=7200, offset=-10800):
        self.monitor.process([self.event(i+1,offset+i*span//max(count-1,1),
                              "192.168.1."+str(i%distinct+1), host=host) for i in range(count)])
    def recent(self, n=5, ip="8.8.4.4", **kw):
        return [self.event(1001+i,i+1,ip,**kw) for i in range(n)]
    def findings(self):
        with closing(sqlite3.connect(self.db)) as db:
            return [json.loads(r[0]) for r in db.execute(
                "SELECT payload FROM findings WHERE rule_id='CS-LIVE-013'")]
    def test_positive(self):
        self.baseline()
        self.monitor.process(self.recent())
        p=self.findings()[0]
        self.assertEqual(p["occurrence_count"],5)
        self.assertEqual(p["baseline_event_count"],100)
        self.assertFalse(p["automatic_response"])
    def test_no_baseline(self):
        self.monitor.process(self.recent())
        self.assertEqual(self.findings(),[])
    def test_insufficient_count(self):
        self.baseline(count=99)
        self.monitor.process(self.recent())
        self.assertEqual(self.findings(),[])
    def test_insufficient_destinations(self):
        self.baseline(distinct=4)
        self.monitor.process(self.recent())
        self.assertEqual(self.findings(),[])
    def test_insufficient_span(self):
        self.baseline(span=300)
        self.monitor.process(self.recent())
        self.assertEqual(self.findings(),[])
    def test_known_destination(self):
        self.baseline()
        self.monitor.process([self.event(900,-600)])
        self.monitor.process(self.recent())
        self.assertEqual(self.findings(),[])
    def test_private_or_non_ip(self):
        self.baseline()
        for ip in ["10.1.1.1","127.0.0.1","224.0.0.1","example.test","2001:4860:4860::8888"]:
            self.monitor.process(self.recent(ip=ip,host="test-host"))
        self.assertEqual(self.findings(),[])
    def test_insufficient_repetition(self):
        self.baseline()
        self.monitor.process(self.recent(4))
        self.assertEqual(self.findings(),[])
    def test_group_and_restart(self):
        self.baseline()
        self.monitor.process(self.recent())
        self.monitor=LiveMonitor(self.db)
        result=self.monitor.process([self.event(1006,6)])
        self.assertEqual(result["new_findings"],0)
        self.assertEqual(self.findings()[0]["occurrence_count"],6)
        self.assertEqual(len(self.findings()),1)
    def test_duplicate(self):
        self.baseline()
        e=self.recent()
        self.monitor.process(e)
        self.monitor.process(e)
        self.assertEqual(self.findings()[0]["occurrence_count"],5)
    def test_host_isolation(self):
        self.baseline()
        self.monitor.process(self.recent(host="other-host"))
        self.assertEqual(self.findings(),[])
    def test_channel_isolation(self):
        self.baseline()
        self.monitor.process(self.recent(channel="Security"))
        self.assertEqual(self.findings(),[])
    def test_stale_baseline(self):
        self.baseline(offset=-100000)
        self.monitor.process(self.recent())
        self.assertEqual(self.findings(),[])
    def test_bucket_boundary(self):
        self.baseline()
        self.monitor.process([self.event(1100+i,298+i) for i in range(5)])
        self.assertEqual(self.findings(),[])
