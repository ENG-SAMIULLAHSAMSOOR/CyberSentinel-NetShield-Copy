# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from test_netshield import server, make_server, fixture

HEADER = b"#Version: 1.5\r\n#Fields: date time action protocol src-ip dst-ip src-port dst-port path\r\n"
ALLOW = b"2026-12-05 20:44:10 ALLOW TCP 192.168.1.2 203.0.113.7 49152 443 SEND\r\n"
DROP = b"2026-12-05 20:44:11 DROP TCP 203.0.113.7 192.168.1.2 12345 443 RECEIVE\r\n"

class LiveLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"pfirewall.log"
        self.profile={"status":"available","data":[{"log_allowed":"True","log_blocked":"True","log_path":str(self.path)}]}
    def tearDown(self): self.tmp.cleanup()
    def test_native_header_and_events(self):
        self.path.write_bytes(HEADER+ALLOW+DROP)
        rows=server.read_firewall_log(self.path)
        self.assertEqual([x["action"] for x in rows],["ALLOW","DROP"])
        self.assertEqual(rows[0]["destination_port"],"443")
        self.assertEqual(rows[1]["direction"],"RECEIVE")
        self.assertEqual(rows,server.read_firewall_log(self.path))
    def test_identical_rows_distinct_offsets(self):
        self.path.write_bytes(HEADER+ALLOW+ALLOW)
        rows=server.read_firewall_log(self.path)
        self.assertNotEqual(rows[0]["id"],rows[1]["id"])
    def test_partial_and_malformed(self):
        self.path.write_bytes(HEADER+ALLOW+b"garbage\n"+DROP.rstrip())
        self.assertEqual(len(server.read_firewall_log(self.path)),1)
    def test_tail_bounded(self):
        self.path.write_bytes(HEADER+ALLOW*3000+DROP)
        rows=server.read_firewall_log(self.path)
        self.assertEqual(len(rows),400)
        self.assertEqual(rows[-1]["action"],"DROP")
    def test_invalid_header(self):
        self.path.write_text("invalid")
        self.assertEqual(server.live_firewall_logs(self.profile)["logs"]["status"],"unavailable")
    def test_missing_or_disabled(self):
        self.assertEqual(server.live_firewall_logs(self.profile)["logs"]["status"],"unavailable")
        self.profile["data"][0]["log_allowed"]="False"
        self.profile["data"][0]["log_blocked"]="False"
        self.path.write_bytes(HEADER+ALLOW)
        self.assertIn("not enabled",server.live_firewall_logs(self.profile)["logs"]["reason"])
    def test_shared_path_counted_once(self):
        self.path.write_bytes(HEADER+ALLOW+DROP)
        self.profile["data"]*=3
        data=server.live_firewall_logs(self.profile)["logs"]["data"][0]
        self.assertEqual((data["allowed"],data["denied"],data["configured_files"]),(1,1,1))
    def test_empty_readable_file(self):
        self.path.write_bytes(HEADER)
        data=server.live_firewall_logs(self.profile)["logs"]["data"][0]
        self.assertEqual((data["allowed"],data["denied"]),(0,0))
    def test_route_requires_auth_and_cached_profiles(self):
        self.path.write_bytes(HEADER+ALLOW+DROP)
        sample=fixture();sample["profiles"]=self.profile
        token="isolated-fixture-not-a-real-token456"
        httpd=make_server(token,0,lambda:sample)
        thread=threading.Thread(target=httpd.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        thread.start()
        base="http://"+httpd.authority
        try:
            with self.assertRaises(HTTPError) as e:urlopen(base+"/api/live")
            self.assertEqual(e.exception.code,401);e.exception.close()
            with self.assertRaises(HTTPError) as e:urlopen(Request(base+"/api/live",headers={"Authorization":"Bearer "+token}))
            self.assertEqual(e.exception.code,503);e.exception.close()
            with urlopen(Request(base+"/api/snapshot",headers={"Authorization":"Bearer "+token})) as r:r.read()
            with urlopen(Request(base+"/api/live",headers={"Authorization":"Bearer "+token})) as r:
                self.assertEqual(json.load(r)["logs"]["data"][0]["denied"],1)
        finally:httpd.shutdown();httpd.server_close();thread.join()

if __name__=="__main__":unittest.main()
