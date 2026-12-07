# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import json
import sys
import tempfile
import time
import unittest
from contextlib import closing
from datetime import datetime,timezone,timedelta
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"cybersentinel/modules/live_monitor"))
from monitor import LiveMonitor
from soc_operations import import_indicators, match_indicators, create_incident, add_finding, transition, show_incident

class SocOperationsTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.engine=LiveMonitor(Path(self.temp.name)/"test.db")
    def tearDown(self):
        self.temp.cleanup()
    def indicator(self, **kw):
        data=dict(address="192.0.2.10",source="isolated regression fixture",
                  confidence=70,expires_at=(datetime.now(timezone.utc)+timedelta(days=1)).isoformat())
        data.update(kw);return data
    def event(self,n=1,**kw):
        data=dict(channel="Microsoft-Windows-Sysmon/Operational",event_id=3,
            record_id=n,host="test",timestamp=datetime.now(timezone.utc).isoformat(),
            destination_ip="192.0.2.10",destination_port=443)
        data.update(kw);return data
    def load(self,items):
        with closing(self.engine.connect()) as db,db:
            return import_indicators(db,items)
    def fingerprints(self):
        with closing(self.engine.connect()) as db:
            return [r[0] for r in db.execute("SELECT fingerprint FROM findings")]
    def findings(self):
        with closing(self.engine.connect()) as db:
            return [json.loads(r[0]) for r in db.execute("SELECT payload FROM findings WHERE rule_id='CS-LIVE-014'")]
    def test_match(self):
        self.load([self.indicator()])
        self.engine.process([self.event()])
        p=self.findings()[0]
        self.assertEqual(p["indicator_matches"][0]["confidence"],70)
        self.assertFalse(p["automatic_response"])
    def test_empty(self):
        self.engine.process([self.event()])
        self.assertEqual(self.findings(),[])
    def test_nonmatch(self):
        self.load([self.indicator()])
        self.engine.process([self.event(destination_ip="192.0.2.11")])
        self.assertEqual(self.findings(),[])
    def test_wrong_channel(self):
        self.load([self.indicator()])
        self.engine.process([self.event(channel="Security")])
        self.assertEqual(self.findings(),[])
    def test_expired(self):
        self.load([self.indicator()])
        with closing(self.engine.connect()) as db,db:
            db.execute("UPDATE intel_indicators SET expires_at=?",(time.time()-10,))
        self.engine.process([self.event()]);self.assertEqual(self.findings(),[])
    def test_invalid_import_atomic(self):
        with self.assertRaises(ValueError):
            self.load([self.indicator(),self.indicator(address="not-an-ip")])
        with closing(self.engine.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM intel_indicators").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM intel_imports").fetchone()[0],0)
    def test_expired_input(self):
        with self.assertRaises(ValueError):
            self.load([self.indicator(expires_at="2020-01-01T00:00:00Z")])
    def test_bad_confidence(self):
        with self.assertRaises(ValueError):
            self.load([self.indicator(confidence=101)])
        with self.assertRaises(ValueError):
            self.load([self.indicator(confidence=True)])
    def test_upsert(self):
        self.load([self.indicator()]);self.load([self.indicator(confidence=95)])
        with closing(self.engine.connect()) as db:
            self.assertEqual(db.execute("SELECT confidence FROM intel_indicators").fetchone()[0],95)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM intel_imports").fetchone()[0],2)
    def test_ipv6_normalized(self):
        self.load([self.indicator(address="2001:db8::1")])
        self.engine.process([self.event(destination_ip="2001:0db8:0:0:0:0:0:1")])
        self.assertEqual(len(self.findings()),1)
    def test_multiple_sources(self):
        self.load([self.indicator(),self.indicator(source="another fixture")])
        self.engine.process([self.event()])
        self.assertEqual(len(self.findings()),1)
        self.assertEqual(len(self.findings()[0]["indicator_matches"]),2)
    def test_duplicate_event(self):
        self.load([self.indicator()]);e=self.event()
        self.engine.process([e]);self.engine.process([e])
        self.assertEqual(len(self.findings()),1)
    def make_case(self):
        self.load([self.indicator()])
        self.engine.process([self.event(1),self.event(2)])
        f=self.fingerprints()
        with closing(self.engine.connect()) as db,db:
            case=create_incident(db,"Fixture incident",f[0])
        return case,f
    def test_lifecycle(self):
        case,f=self.make_case()
        for status in ["investigating","resolved","closed"]:
            with closing(self.engine.connect()) as db,db:
                transition(db,case,status,"Fixture note")
        with closing(self.engine.connect()) as db:
            data=show_incident(db,case)
            self.assertEqual(data["status"],"closed")
            self.assertEqual(len(data["history"]),4)
    def test_link(self):
        case,f=self.make_case()
        with closing(self.engine.connect()) as db,db:
            add_finding(db,case,f[1])
        with closing(self.engine.connect()) as db:
            self.assertEqual(len(show_incident(db,case)["findings"]),2)
    def test_duplicate_link(self):
        case,f=self.make_case()
        with self.assertRaises(ValueError):
            with closing(self.engine.connect()) as db,db:
                add_finding(db,case,f[0])
    def test_invalid_transition(self):
        case,f=self.make_case()
        with self.assertRaises(ValueError):
            with closing(self.engine.connect()) as db,db:
                transition(db,case,"closed","No")
        with closing(self.engine.connect()) as db:
            self.assertEqual(show_incident(db,case)["status"],"open")
    def test_missing_finding(self):
        with self.assertRaises(ValueError):
            with closing(self.engine.connect()) as db,db:
                create_incident(db,"Missing","none")
        with closing(self.engine.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],0)
    def test_reopen(self):
        case,f=self.make_case()
        for status in ["investigating","resolved","investigating"]:
            with closing(self.engine.connect()) as db,db:
                transition(db,case,status,"Fixture note")
        with closing(self.engine.connect()) as db:
            self.assertEqual(show_incident(db,case)["status"],"investigating")
