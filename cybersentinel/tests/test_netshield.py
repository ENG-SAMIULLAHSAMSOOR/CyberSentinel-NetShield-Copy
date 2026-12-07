# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import json
import importlib.util
import sys
import threading
import unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("netshield_server",ROOT/"cybersentinel/modules/netshield/server.py")
server=importlib.util.module_from_spec(spec);spec.loader.exec_module(server)
make_server,SnapshotCache=server.make_server,server.SnapshotCache

def fixture():
    return {"captured_at":"2026-01-01T00:00:00Z",
            "profiles":{"status":"available","data":[{"name":"Private","enabled":"True"}]},
            "rules":{"status":"available","data":[{"total":1,"enabled":1,"blocked":0,"items":[]}]},
            "interfaces":{"status":"available","data":[]},
            "sessions":{"status":"available","data":[{"established":0,"total":0,"items":[]}]},
            "logs":{"status":"unavailable","data":[]}}

class NetShieldTests(unittest.TestCase):
    def setUp(self):
        self.token="isolated-fixture-not-a-real-token123"
        self.calls=0
        def provider():
            self.calls+=1
            return fixture()
        self.server=make_server(self.token,0,provider)
        self.base="http://"+self.server.authority
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        self.thread.start()
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join()
    def request(self,path="/api/snapshot",auth=True,headers=None,body=None):
        h={"Authorization":"Bearer "+self.token} if auth else {}
        if headers:h.update(headers)
        req=Request(self.base+path,headers=h,data=body)
        return urlopen(req,timeout=5)
    def reject(self,status,*a,**kw):
        with self.assertRaises(HTTPError) as ctx:self.request(*a,**kw)
        self.assertEqual(ctx.exception.code,status)
        ctx.exception.close()
    def test_api(self):
        with self.request() as r:
            self.assertEqual(json.loads(r.read()),fixture())
    def test_missing_token(self):
        self.reject(401,auth=False)
    def test_wrong_token(self):
        self.reject(401,headers={"Authorization":"Bearer invalid"})
    def test_bad_host(self):
        self.reject(403,headers={"Host":"example.test"})
    def test_no_write(self):
        self.reject(405,body=b'{}')
        self.assertEqual(self.calls,0)
    def test_cache(self):
        for _ in range(2):
            with self.request() as r:r.read()
        self.assertEqual(self.calls,1)
    def test_static(self):
        with self.request("/",auth=False) as r:
            self.assertIn(b"Network Zone Topology",r.read())
            self.assertIn("frame-ancestors 'none'",r.headers["Content-Security-Policy"])
    def test_unavailable(self):
        self.server.cache=SnapshotCache(lambda:(_ for _ in ()).throw(RuntimeError("test unavailable")))
        self.reject(503)
    def test_unknown(self):
        self.reject(404,"/api/unknown")
    def test_loopback(self):
        self.assertEqual(self.server.server_address[0],"127.0.0.1")
    def test_short_token(self):
        with self.assertRaises(ValueError):make_server("short",0,fixture)
    def test_assets(self):
        for f in ("/app.css","/app.js"):
            with self.request(f,auth=False) as r:self.assertGreater(len(r.read()),100)
