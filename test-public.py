# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.machinery
import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
import configure

mod = importlib.machinery.SourceFileLoader("public_server",str(Path(__file__).with_name("sync-v13.py"))).load_module()
class TestPublic(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.private=Path(self.temp.name)/"private"
        self.profiles={"console_a":{"uid":"00002001","aid":"aaaabbbbccccdddd"},"console_b":{"uid":"00002002","aid":"eeeebbbbccccdddd"}}
        configure.create(self.private,"192.168.10.10",self.profiles)
        self.store=self.private/"store"
        self.server=mod.Server(("127.0.0.1",0),self.store,public=True)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join();self.temp.cleanup()
    def request(self,path,cid="admin",body=None):
        token=(self.store/(cid+".token")).read_text().strip() if cid else "wrong"
        req=urllib.request.Request(f"http://127.0.0.1:{self.server.server_port}"+path,data=None if body is None else json.dumps(body).encode(),headers={"Authorization":"Bearer "+token,"X-SaveProbe-Version":"1.3"})
        try:
            with urllib.request.urlopen(req,timeout=5) as r: return r.status,r.read()
        except urllib.error.HTTPError as e: return e.code,e.read()
    def test_paused_and_auth(self):
        status,body=self.request("/admin/status")
        self.assertEqual(status,200)
        self.assertTrue(json.loads(body)["paused"])
        self.assertFalse(json.loads(body)["experimental_native_available"])
        self.assertEqual(self.request("/admin/status",None)[0],401)
        self.assertEqual(self.request("/admin/auto-first",body={"enabled":True})[0],409)
        self.assertEqual(self.request("/admin/native-full",body={"title":"PPSA99999","source":"console_a","expected":{},"experimental":True})[0],409)
    def test_profiles(self):
        self.assertEqual(mod.USERS["console_a"],"00002001")
        obj={"console":"console_a","uid":"00002001","title":"PPSA99999","files":[]}
        self.assertEqual(self.request("/v1/snapshot","console_a",obj)[0],201)
        obj["uid"]="00002002"
        self.assertEqual(self.request("/v1/snapshot","console_a",obj)[0],409)
        obj.update(uid="00002001",title="PPSA93339")
        self.assertEqual(self.request("/v1/snapshot","console_a",obj)[0],409)
    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):configure.create(self.private,"192.168.10.10",self.profiles)
        self.assertEqual((self.store/"admin.token").stat().st_mode & 0o777,0o600)
        self.assertEqual((self.private/"generated/console_a/config-v10.h").stat().st_mode & 0o777,0o600)
        self.assertNotEqual((self.store/"console_a.token").read_text(),(self.store/"console_b.token").read_text())
    def test_reject_invalid_settings(self):
        with self.assertRaises(ValueError): configure.validate("8.8.8.8",self.profiles)
        self.profiles["console_b"]["uid"]=self.profiles["console_a"]["uid"]
        with self.assertRaises(ValueError): configure.validate("192.168.10.10",self.profiles)
if __name__=="__main__": unittest.main()
