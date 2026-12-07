# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from test_netshield import server, fixture

class InventoryTests(unittest.TestCase):
    def test_soc_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"db.sqlite"
            now=time.time()
            with closing(sqlite3.connect(p)) as db, db:
                db.execute("CREATE TABLE findings (fingerprint,rule_id,severity,risk_score,created_at,status)")
                db.execute("INSERT INTO findings VALUES ('fp','CS-LIVE-012','low',10,'2026-12-05','requires_review')")
                db.execute("CREATE TABLE intel_indicators(address,source,confidence,expires_at,imported_at)")
                db.executemany("INSERT INTO intel_indicators VALUES (?,?,?,?,?)",[
                    ("203.0.113.1","fixture",75,now+3600,now-60),
                    ("203.0.113.2","fixture",75,now-1,now-120),
                    ("203.0.113.3","fixture",75,now+3600,now+60)])
            before=p.read_bytes()
            results=server.soc_inventory("threats",p)
            self.assertEqual(results["total"],1)
            self.assertEqual(results["severity"],{"low":1})
            self.assertEqual(server.soc_inventory("ips",p)["data"][0]["rule_id"],"CS-LIVE-012")
            intel=server.soc_inventory("intel",p)
            self.assertEqual(intel["total"],1)
            self.assertEqual(intel["data"][0]["address"],"203.0.113.1")
            self.assertEqual(p.read_bytes(),before)
    def test_missing_database(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"missing.sqlite"
            self.assertEqual(server.soc_inventory("intel",p)["status"],"unavailable")
            self.assertFalse(p.exists())
    def test_bad_schema(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"db.sqlite"
            with closing(sqlite3.connect(p)) as db,db:db.execute("CREATE TABLE unrelated(id)")
            self.assertEqual(server.soc_inventory("threats",p)["status"],"unavailable")
    def test_inventory_routes(self):
        sample=fixture()
        sample["rules"]["data"][0]["items"]=[{"id":"known-rule"}]
        tok="isolated-fixture-not-a-real-token333"
        httpd=server.make_server(tok,0,lambda:sample)
        calls=[]
        class Inventory:
            def get(self,s,r):
                calls.append((s,r))
                return server.inventory_result([{"name":"fixture"}])
        httpd.inventory=Inventory()
        t=threading.Thread(target=httpd.serve_forever,kwargs={"poll_interval":.01},daemon=True);t.start()
        def get(path,auth=True):
            with urlopen(Request("http://"+httpd.authority+path,headers={"Authorization":"Bearer "+tok} if auth else {}),timeout=5) as response:
                return json.load(response)
        def reject(path,expected,auth=True):
            with self.assertRaises(HTTPError) as e:get(path,auth)
            self.assertEqual(e.exception.code,expected);e.exception.close()
        try:
            reject("/api/inventory/nat",401,False)
            reject("/api/inventory/unknown",404)
            reject("/api/inventory/rule?id=known-rule",400)
            get("/api/snapshot")
            reject("/api/inventory/rule?id=*",400)
            reject("/api/inventory/rule?id=-File",400)
            self.assertEqual(get("/api/inventory/rule?id=known-rule")["status"],"available")
            self.assertEqual(get("/api/inventory/threats")["data"],[{"name":"fixture"}])
            self.assertEqual(calls,[("rule","known-rule"),("threats","")])
        finally:
            httpd.shutdown();httpd.server_close();t.join()
