# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import json
import sqlite3
from contextlib import closing
import sys
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "cybersentinel/modules/live_monitor"))
from monitor import LiveMonitor

class ContextualDetectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "test.db"
        self.engine = LiveMonitor(self.db)
    def tearDown(self):
        self.temp.cleanup()
    def event(self, n=1, **changes):
        e = dict(channel="Microsoft-Windows-Sysmon/Operational", event_id=9,
                 record_id=n, host="test", timestamp=(datetime(2026,1,1,tzinfo=timezone.utc)
                    + timedelta(seconds=n)).isoformat(), process="System",
                 image_path="System", process_id="4", device=r"\Device\Harddisk0")
        e.update(changes)
        return e
    def findings(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            return [(s,r,json.loads(p)) for s,r,p in db.execute(
                "SELECT severity,risk_score,payload FROM findings")]
    def test_system(self):
        self.engine.process([self.event()])
        s,r,p = self.findings()[0]
        self.assertEqual((s,r),("low",30))
        self.assertFalse(p["identity_verified"])
        self.assertFalse(p["automatic_response"])
    def test_svchost(self):
        self.engine.process([self.event(process="svchost.exe",
            image_path=r"C:\Windows\System32\svchost.exe", process_id="123")])
        self.assertEqual(self.findings()[0][:2],("low",40))
    def test_user_path(self):
        self.engine.process([self.event(process="svchost.exe",
            image_path=r"C:\Users\Test\AppData\svchost.exe")])
        self.assertEqual(self.findings()[0][:2],("high",75))
    def test_unknown(self):
        self.engine.process([self.event(image_path="", process=""),self.event(2,image_path="",process="")])
        self.assertEqual([x[:2] for x in self.findings()],[("medium",60)]*2)
    def test_system_wrong_pid(self):
        self.engine.process([self.event(process_id="12")])
        self.assertEqual(self.findings()[0][:2],("medium",60))
    def test_group_across_restart(self):
        self.engine.process([self.event(1)])
        result = LiveMonitor(self.db).process([self.event(2)])
        self.assertEqual(result["new_findings"],0)
        self.assertEqual(self.engine.summary()["events"],2)
        p = self.findings()[0][2]
        self.assertEqual(p["occurrence_count"],2)
        self.assertEqual(len(p["evidence_event_keys"]),2)
    def test_duplicate(self):
        e = self.event()
        self.engine.process([e,e])
        self.engine.process([e])
        self.assertEqual(self.findings()[0][2]["occurrence_count"],1)
    def test_distinct_identity(self):
        self.engine.process([self.event(),self.event(2,host="other"),
            self.event(3,device="other"),self.event(4,process_id="5"),self.event(301)])
        self.assertEqual(len(self.findings()),5)
    def test_missing_device(self):
        self.engine.process([self.event(device=""),self.event(2,device="")])
        self.assertEqual(len(self.findings()),2)
    def test_missing_pid(self):
        self.engine.process([self.event(process_id=""),self.event(2,process_id="")])
        self.assertEqual(len(self.findings()),2)
    def test_rollback(self):
        with self.assertRaises(ValueError):
            self.engine.process([self.event(),self.event(2,destination_port=-1)])
        self.assertEqual(self.engine.summary()["events"],0)
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM event_context").fetchone()[0],0)
    def test_preserve_old(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?)",
                ("legacy","CS-LIVE-012","medium",60,'{"legacy":true}',"old","requires_review"))
        self.engine.process([self.event()])
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(db.execute("SELECT payload FROM findings WHERE fingerprint='legacy'").fetchone()[0],
                '{"legacy":true}')
    def test_out_of_order(self):
        self.engine.process([self.event(5)])
        self.engine.process([self.event(1)])
        p=self.findings()[0][2]
        self.assertEqual(p["last_seen"]-p["first_seen"],4)
    def test_status_preserved(self):
        self.engine.process([self.event()])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE findings SET status='reviewed'")
        self.engine.process([self.event(2)])
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(db.execute("SELECT status FROM findings").fetchone()[0],"reviewed")

if __name__ == "__main__":
    unittest.main()
