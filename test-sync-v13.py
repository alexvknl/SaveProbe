# SPDX-License-Identifier: GPL-3.0-or-later
import copy
import hashlib
import tempfile
import struct
import unittest
from pathlib import Path
from importlib.machinery import SourceFileLoader

mod = SourceFileLoader("sync_v10", str(Path(__file__).with_name("sync-v13.py"))).load_module()
A, B = "console_a", "console_b"
mod.USERS.update({A:"00001001", B:"00001002"})
T = "PPSA38500"
META = "1:546573742047616d65:536c6f74::323032302d30312d30315431343a30363a33322e30305a"
META2 = "2:546573742047616d65:536c6f74323a::323032302d30312d30315431343a30363a33332e30305a"
def fixture(data, ext=1):
    b = bytearray(2*65536)
    struct.pack_into("<QQ", b, 0, 2, 20130315)
    struct.pack_into("<I", b, 0x20, 65536)
    struct.pack_into("<Q", b, 0x38, 2)
    struct.pack_into("<I", b, 0x368, ext)
    b[65536:65536+len(data)] = data
    return bytes(b)

class Test(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.r = mod.Repository(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()
    def entry(self, name, data, meta=META):
        if meta != "-" and name.startswith("sdimg_") and len(data) < 0x36c:
            data = fixture(data)
        sha = hashlib.sha256(data).hexdigest()
        (self.r.blobs / sha).write_bytes(data)
        return {"name": name, "bytes": len(data), "sha256": sha, "meta": meta}
    def snap(self, cid, *entries, title=T):
        return {"console": cid, "uid": mod.USERS[cid], "title": title, "files": list(entries)}
    def setup_pair(self):
        a = self.snap(A, self.entry("sdimg_slot", b"AAA"), self.entry("sdimg_sce_bu_slot", b"111", "-"))
        b = self.snap(B, self.entry("sdimg_slot", b"BBB"), self.entry("sdimg_SAVEDATA00", b"000", "-"))
        self.r.observe(A, a); self.r.observe(B, b); self.r.enable(T, A)
        return a, b
    def apply(self, target, snap, candidate=b"CCC"):
        sid = self.r.observe(target, snap)
        j = self.r.claim(target, T, sid)
        self.assertEqual(list(j["changes"]), ["sdimg_slot"])
        e = self.entry("sdimg_slot", candidate, j["changes"]["sdimg_slot"]["entry"]["meta"])
        db = self.entry("sdimg_db", b"sqlite", "-")
        self.r.ready(target, j["id"], db["sha256"] + "\nsdimg_slot\t" + e["sha256"])
        after = self.snap(target, e, *[f for f in snap["files"] if f["name"] != "sdimg_slot"])
        self.r.complete(target, j["id"], after)
        return after
    def test_both_directions_offline(self):
        a,b = self.setup_pair()
        self.assertEqual(self.r.work(B), [T])
        b = self.apply(B,b)
        self.assertEqual(self.r.work(B), [])
        a["files"][0] = self.entry("sdimg_slot", b"DDD", META2)
        self.r.observe(A,a) # B offline
        self.assertEqual(self.r.game(T)["latest"], 2)
        b = self.apply(B,b,b"EEE")
        b["files"][0] = self.entry("sdimg_slot", b"FFF", META)
        self.r.observe(B,b) # A offline
        self.assertEqual(self.r.game(T)["latest"], 3)
        self.apply(A,a,b"GGG")
        self.assertEqual(self.r.game(T)["applied"][A]["rev"],3)
    def test_conflict(self):
        a,b = self.setup_pair()
        b["files"][0] = self.entry("sdimg_slot", b"DDD")
        self.r.observe(B,b)
        self.assertIn("Conflict",self.r.game(T)["blocked"])
        self.assertEqual(self.r.work(B),[])
    def test_new_and_missing(self):
        a,b = self.setup_pair()
        a["files"].append(self.entry("sdimg_slot2",b"123"))
        self.r.observe(A,a)
        self.assertIn("Inventory", self.r.game(T)["blocked"])
        self.assertEqual(self.r.work(B),[])
        z=self.snap(A,self.entry("slot_04/progress.sav",b"abc","-"),title=mod.ZELDA)
        self.r.observe(A,z)
        self.assertFalse(self.r.game(mod.ZELDA)["enabled"])
        with self.assertRaises(ValueError): self.r.enable(mod.ZELDA,A)
        n=self.snap(A,self.entry("sdimg_slot",b"123"),title="PPSA12345")
        self.r.observe(A,n)
        self.assertEqual(self.r.game("PPSA12345")["observed"][A]["count"],1)
    def test_failure_durable_and_incorrect_after(self):
        a,b=self.setup_pair()
        sid=self.r.observe(B,b);j=self.r.claim(B,T,sid)
        self.assertEqual(self.r.work(B),[])
        db=self.entry("sdimg_db",b"sqlite","-")
        e=self.entry("sdimg_slot",b"CCC")
        self.r.ready(B,j["id"],db["sha256"]+"\nsdimg_slot\t"+e["sha256"])
        altered=self.snap(B,e) # missing local-only save
        with self.assertRaises(ValueError): self.r.complete(B,j["id"],altered)
        self.r.fail(B,j["id"])
        r=mod.Repository(self.temp.name)
        self.assertEqual(r.work(B),[])
        self.assertIn("Interrupted",r.game(T)["blocked"])
    def test_unenrolled_and_pause(self):
        a=self.snap(A,self.entry("sdimg_slot",b"AAA"))
        self.r.observe(A,a)
        self.assertEqual(self.r.work(B),[])
        with self.assertRaises(ValueError): self.r.enable(T,A)
        b=self.snap(B,self.entry("sdimg_slot",b"BBB"));self.r.observe(B,b)
        self.r.enable(T,A);self.r.state["paused"]=True;self.r.save()
        self.assertEqual(self.r.work(B),[])
    def test_metadata_only_publishes(self):
        a,b=self.setup_pair()
        self.apply(B,b)
        a["files"][0]["meta"]=META2
        self.r.observe(A,a)
        self.assertEqual(self.r.game(T)["latest"],2)
    def test_invalid_blob(self):
        e=self.entry("sdimg_slot",b"AAA")
        (self.r.blobs/e["sha256"]).write_bytes(b"BBB")
        with self.assertRaises(ValueError): self.r.observe(A,self.snap(A,e))

    def zp(self,cid,slot,data=b"abc",extra=()):
        return self.snap(cid,self.entry(slot+"/caption.sav",data,"-"),self.entry(slot+"/progress.sav",data+b"x","-"),*extra,title=mod.ZELDA)
    def zpair(self):
        a=self.zp(A,"slot_00",b"AAA",(self.entry("account.sav",b"A-profile","-"), self.entry("option.sav",b"A-opts","-")))
        b=self.zp(B,"slot_00",b"BB",(self.entry("account.sav",b"B-profile","-"), self.entry("option.sav",b"B-opts","-")))
        self.r.observe(A,a);self.r.observe(B,b)
        with self.assertRaises(ValueError):self.r.enable(mod.ZELDA,A)
        self.r.enable(mod.ZELDA,A,experimental=True)
        return a,b
    def zapply(self,cid,b):
        sid=self.r.observe(cid,b);j=self.r.claim(cid,mod.ZELDA,sid)
        changes={n: v["entry"] for n,v in j["changes"].items()}
        body="-\n"+"\n".join(n+"\t"+f["sha256"] for n,f in changes.items())
        self.r.ready(cid,j["id"],body)
        result={f["name"]:f for f in b["files"]}
        result.update(changes)
        after=self.snap(cid,*result.values(),title=mod.ZELDA)
        self.r.complete(cid,j["id"],after)
        return after
    def test_zelda_existing_variable_sizes_new_pair_and_reverse(self):
        a,b=self.zpair()
        b=self.zapply(B,b)
        self.assertIn(b"B-profile",[ (self.r.blobs/f["sha256"]).read_bytes() for f in b["files"] if f["name"]=="account.sav"])
        a["files"]+=self.zp(A,"slot_01",b"new")["files"]
        self.r.observe(A,a)
        self.assertEqual(self.r.game(mod.ZELDA)["latest"],2)
        b=self.zapply(B,b)
        self.assertEqual(len(mod.entries(b)),4)
        b["files"][0]=self.entry(b["files"][0]["name"],b"progress updated","-")
        self.r.observe(B,b)
        self.assertEqual(self.r.game(mod.ZELDA)["latest"],3)
        a=self.zapply(A,a)
        self.assertEqual(mod.entries(a),mod.entries(b))
    def test_zelda_deletion_and_incomplete_pair_block(self):
        a,b=self.zpair();b=self.zapply(B,b)
        a["files"].append(self.entry("slot_01/progress.sav",b"new","-"))
        self.r.observe(A,a)
        self.assertTrue(self.r.game(mod.ZELDA)["blocked"])
        self.assertEqual(self.r.work(B),[])
    def test_zelda_wrong_candidate(self):
        a,b=self.zpair();sid=self.r.observe(B,b);j=self.r.claim(B,mod.ZELDA,sid)
        with self.assertRaises(ValueError):
            self.r.ready(B,j["id"],"-\n"+"\n".join(n+"\t"+"f"*64 for n in j["changes"]))
    def test_zelda_pre_authorization_cancellation_isolated(self):
        a,b=self.zpair()
        self.setup_pair()
        gta=copy.deepcopy(self.r.game(T))
        j=self.r.claim(B,mod.ZELDA,self.r.observe(B,b))
        self.r.cancel_prepare(B,j["id"],b)
        self.assertFalse(self.r.game(mod.ZELDA)["enabled"])
        self.assertIsNone(self.r.game(mod.ZELDA)["job"])
        self.assertEqual(self.r.game(T),gta)
        self.assertIn(T,self.r.work(B))
    def recovery_fixture(self):
        a,b=self.zpair()
        self.setup_pair()  # unrelated title revision and state must be unchanged
        g=self.r.game(mod.ZELDA)
        j=self.r.claim(B,mod.ZELDA,self.r.observe(B,b))
        self.r.ready(B,j["id"],"-\n"+"\n".join(n+"\t"+v["entry"]["sha256"] for n,v in j["changes"].items()))
        self.r.fail(B,j["id"])
        self.r.state["paused"]=True
        self.r.recovery_id=j["id"]
        self.r.save()
        return a,b,j,g
    def test_zelda_recovery_full_snapshot_and_idempotent(self):
        a,b,j,g=self.recovery_fixture()
        gta=copy.deepcopy(self.r.game(T))
        self.r.recover_zelda(B,j["id"],b)
        self.assertTrue(self.r.state["paused"])
        self.assertFalse(g["enabled"])
        self.assertIsNone(g["job"])
        self.assertEqual(self.r.game(T),gta)
        self.assertEqual(g["applied"][B]["rev"],0)
        record=self.r.root/"jobs"/(j["id"]+".json")
        self.assertEqual(__import__("json").loads(record.read_text())["status"],"cancelled_verified_unchanged")
        previous=record.read_bytes()
        self.r=mod.Repository(self.temp.name,j["id"])
        self.r.recover_zelda(B,j["id"],b)
        self.assertEqual(record.read_bytes(),previous)
        self.assertEqual(self.r.work(B),[])
        self.r.enable(mod.ZELDA,A,experimental=True)
        self.assertRaises(ValueError,self.r.recover_zelda,B,j["id"],b)
    def test_zelda_recovery_missing_grant_wrong_user_and_unpaused(self):
        a,b,j,g=self.recovery_fixture()
        self.r.recovery_id=None
        self.assertRaises(ValueError,self.r.recover_zelda,B,j["id"],b)
        self.r.recovery_id=j["id"]
        self.assertRaises(ValueError,self.r.recover_zelda,A,j["id"],a)
        self.r.state["paused"]=False
        self.assertRaises(ValueError,self.r.recover_zelda,B,j["id"],b)
        self.assertEqual(g["job"]["status"],"blocked")
    def test_zelda_recovery_partial_write_or_local_option_change_blocked(self):
        a,b,j,g=self.recovery_fixture()
        for name in ("slot_00/caption.sav","option.sav"):
            changed=copy.deepcopy(b)
            changed["files"]=[self.entry(name,b"altered","-") if f["name"]==name else f for f in b["files"]]
            self.assertRaises(ValueError,self.r.recover_zelda,B,j["id"],changed)
            self.assertEqual(g["job"]["status"],"blocked")
        changed=copy.deepcopy(b);changed["files"].pop()
        self.assertRaises(ValueError,self.r.recover_zelda,B,j["id"],changed)
        self.assertEqual(g["job"]["status"],"blocked")
    def test_zelda_recovery_corrupt_backup_blocked(self):
        a,b,j,g=self.recovery_fixture()
        self.r.blobs.joinpath(b["files"][0]["sha256"]).write_bytes(b"bad")
        self.assertRaises(ValueError,self.r.recover_zelda,B,j["id"],b)
        self.assertEqual(g["job"]["status"],"blocked")
    def test_zelda_deletion_never_implicit(self):
        a,b=self.zpair();b=self.zapply(B,b)
        a["files"]=[f for f in a["files"] if not mod.ZSLOT.fullmatch(f["name"])]
        self.r.observe(A,a)
        self.assertTrue(self.r.game(mod.ZELDA)["blocked"])
    def test_resolve_keeps_recovery_and_requires_current_ids(self):
        a,b=self.setup_pair()
        b["files"][0]=self.entry("sdimg_slot",b"DDD")
        self.r.observe(B,b);g=self.r.game(T)
        expected={c:d["id"] for c,d in g["observed"].items()}
        with self.assertRaises(ValueError):self.r.resolve(T,A,{A:"x",B:"y"})
        self.r.resolve(T,A,expected)
        self.assertEqual(g["latest"],2)
        self.assertEqual(self.r.work(B),[T])
        self.assertEqual(len(list((self.r.root/"resolutions").glob("*.json"))),1)
        self.assertEqual(self.r.assessment(B),"PENDING")
        self.assertEqual(self.r.assessment(A),"READY")
        self.apply(B,b)
    def test_optin_conflict_and_no_auto_delete(self):
        a,b=self.setup_pair();b=self.apply(B,b)
        a["files"].append(self.entry("sdimg_slot_new",b"123"))
        self.r.observe(A,a)
        g=self.r.game(T)
        with self.assertRaises(ValueError):self.r.resolve(T,A,{c:d["id"] for c,d in g["observed"].items()})
        self.assertTrue(g["blocked"])
    def test_unsupported_layout_rejected_at_enrollment(self):
        a = self.snap(A, self.entry("sdimg_slot",fixture(b"A",0)))
        b = self.snap(B, self.entry("sdimg_slot",fixture(b"B",0)))
        self.r.observe(A,a); self.r.observe(B,b)
        with self.assertRaisesRegex(ValueError,"Unsupported native PFS layout"):
            self.r.enable(T,A)
        self.assertFalse(self.r.game(T)["enabled"])
        self.assertIsNone(self.r.game(T)["job"])

    def test_unsupported_layout_old_enrollment_isolated(self):
        a,b = self.setup_pair()
        g = self.r.game(T)
        bad = self.entry("sdimg_slot",fixture(b"A",0))
        g["canonical"]["sdimg_slot"]["entry"] = bad # migrated older revision
        sid = self.r.observe(B,b)
        with self.assertRaisesRegex(ValueError,"Unsupported native PFS layout"):
            self.r.claim(B,T,sid)
        self.assertFalse(g["enabled"])
        self.assertIsNone(g["job"])
        self.assertEqual(self.r.assessment(B),"READY")
        self.assertTrue(list((self.r.root/"resolutions").glob("*.json")))

    def test_unsupported_layout_at_observe_isolated(self):
        a,b = self.setup_pair()
        a["files"][0] = self.entry("sdimg_slot",fixture(b"A",0))
        self.r.observe(A,a)
        self.assertFalse(self.r.game(T)["enabled"])
        self.assertEqual(self.r.work(B),[])
        self.assertEqual(self.r.assessment(B),"READY")

    def test_force_recheck_corruption(self):
        a,b=self.setup_pair()
        e=a["files"][0];p=self.r.blobs/e["sha256"]
        self.r.verify_blob(e["sha256"])
        p.write_bytes(b"bad")
        with self.assertRaises(ValueError):self.r.verify_blob(e["sha256"])

class DynamicTest(unittest.TestCase):
    setUp=Test.setUp
    tearDown=Test.tearDown
    entry=Test.entry
    snap=Test.snap
    zp=Test.zp
    zapply=Test.zapply
    ROW="2:1:128:1:0"
    def rows(self,s):
        return {**s,"rows":{f["name"]:self.ROW for f in s["files"] if mod.active(s["title"],f["name"])}}
    def expected(self,title):
        return {c:o["id"] for c,o in self.r.game(title)["observed"].items()}
    def candidate(self,f):
        data=bytearray((self.r.blobs/f["sha256"]).read_bytes())
        data[0xd00]^=1
        return self.entry(f["name"],bytes(data),f["meta"])
    def dynamic_setup(self):
        title="PPSA12345"
        a=self.rows(self.snap(A,self.entry("sdimg_slot0",b"A"),self.entry("sdimg_slot1",b"NEW"),title=title))
        b=self.rows(self.snap(B,self.entry("sdimg_slot0",b"B"),title=title))
        a_id=self.r.observe(A,a);b_id=self.r.observe(B,b)
        self.r.state["paused"]=True
        self.r.enable_native_add(title,A,self.expected(title))
        self.r.state["paused"]=False;self.r.save()
        return title,a,b
    def native_apply(self,title,b):
        cid=b["console"];sid=self.r.observe(cid,b);j=self.r.claim(cid,title,sid)
        self.assertIn("sdimg_slot1",j["changes"])
        db=self.entry("sdimg_db",b"sqlite","-")
        candidates={n:self.candidate(v["entry"]) for n,v in j["changes"].items()}
        self.r.ready(cid,j["id"],db["sha256"]+"\n"+"\n".join(n+"\t"+f["sha256"] for n,f in candidates.items()))
        after={f["name"]:f for f in b["files"]};after.update(candidates)
        after=self.rows(self.snap(cid,*after.values(),title=title))
        self.r.complete(cid,j["id"],after)
        return after
    def test_native_add_initial_and_future(self):
        t,a,b=self.dynamic_setup();b=self.native_apply(t,b)
        self.assertEqual(len(mod.entries(b)),2)
        a["files"].append(self.entry("sdimg_slot2",b"NEW2"))
        self.r.observe(A,self.rows(a))
        self.assertEqual(self.r.game(t)["latest"],2)
        sid=self.r.observe(B,b);j=self.r.claim(B,t,sid)
        self.assertEqual(set(j["changes"]),{"sdimg_slot2"})
        self.assertEqual(j["changes"]["sdimg_slot2"]["row"],self.ROW)
    def test_native_no_evidence(self):
        t="PPSA12345"
        a=self.snap(A,self.entry("sdimg_slot0",b"A"),self.entry("sdimg_slot1",b"N"),title=t)
        b=self.snap(B,self.entry("sdimg_slot0",b"B"),title=t)
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        with self.assertRaises(ValueError):self.r.enable_native_add(t,A,self.expected(t))
        self.assertFalse(self.r.game(t)["enabled"])
    def test_native_bad_candidate_blocked(self):
        t,a,b=self.dynamic_setup()
        j=self.r.claim(B,t,self.r.observe(B,b))
        db=self.entry("sdimg_db",b"sqlite","-")
        c={n:self.entry(n,b"UNRELATED",v["entry"]["meta"]) for n,v in j["changes"].items()}
        with self.assertRaises(ValueError):
            self.r.ready(B,j["id"],db["sha256"]+"\n"+"\n".join(n+"\t"+f["sha256"] for n,f in c.items()))
        self.assertEqual(j["status"],"claimed")
    def test_native_missing_after_row(self):
        t,a,b=self.dynamic_setup()
        j=self.r.claim(B,t,self.r.observe(B,b))
        db=self.entry("sdimg_db",b"sqlite","-")
        c={n:self.candidate(v["entry"]) for n,v in j["changes"].items()}
        self.r.ready(B,j["id"],db["sha256"]+"\n"+"\n".join(n+"\t"+f["sha256"] for n,f in c.items()))
        with self.assertRaises(ValueError):self.r.complete(B,j["id"],self.snap(B,*c.values(),title=t))
        self.assertEqual(self.r.game(t)["applied"][B]["rev"],0)
    def test_cancel_experimental_before_ready(self):
        t,a,b=self.dynamic_setup();j=self.r.claim(B,t,self.r.observe(B,b))
        self.r.cancel_prepare(B,j["id"],b)
        g=self.r.game(t);self.assertFalse(g["enabled"]);self.assertIsNone(g["job"])
        self.assertIn("target unchanged",g["blocked"])
        self.assertEqual(self.r.assessment(B),"READY")
        self.assertTrue((self.r.root/"jobs"/(j["id"]+".json")).is_file())
    def test_cancel_reject_changed_target_and_authorized_job(self):
        t,a,b=self.dynamic_setup();j=self.r.claim(B,t,self.r.observe(B,b))
        altered=self.rows(self.snap(B,self.entry("sdimg_slot0",b"edited"),title=t))
        with self.assertRaises(ValueError):self.r.cancel_prepare(B,j["id"],altered)
        db=self.entry("sdimg_db",b"sqlite","-")
        c={n:self.candidate(v["entry"]) for n,v in j["changes"].items()}
        self.r.ready(B,j["id"],db["sha256"]+"\n"+"\n".join(n+"\t"+f["sha256"] for n,f in c.items()))
        with self.assertRaises(ValueError):self.r.cancel_prepare(B,j["id"],b)
        self.assertEqual(j["status"],"ready")
    def test_native_remove_stays_blocked(self):
        t,a,b=self.dynamic_setup();self.native_apply(t,b)
        a["files"]=a["files"][:1];self.r.observe(A,self.rows(a))
        self.assertIn("Inventory",self.r.game(t)["blocked"])
    def test_native_legacy_remains_archive(self):
        t="PPSA28101"
        a=self.rows(self.snap(A,self.entry("sdimg_slot",fixture(b"A",0)),title=t))
        b=self.rows(self.snap(B,self.entry("sdimg_slot",fixture(b"B",0)),title=t))
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        with self.assertRaises(ValueError):self.r.enable_native_add(t,A,self.expected(t))
        self.assertEqual(self.r.capabilities(t)["consoles"][A]["files"][0]["fs_ext"],0)
    def test_native_empty_target_blocked(self):
        t="PPSA12345";a=self.rows(self.snap(A,self.entry("sdimg_slot",b"A"),title=t));b=self.snap(B,title=t)
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        with self.assertRaises(ValueError):self.r.enable_native_add(t,A,self.expected(t))
    def zsetup(self):
        account=self.entry("account.sav",b"same","-")
        a=self.zp(A,"slot_00",b"A",(account,));a["files"]+=self.zp(A,"slot_01",b"A2")["files"]
        b=self.zp(B,"slot_00",b"B",(account,));b["files"]+=self.zp(B,"slot_01",b"B2")["files"]
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        self.r.enable_zelda_delete(mod.ZELDA,A,self.expected(mod.ZELDA))
        self.r.state["paused"]=False;self.r.save();b=self.zapply(B,b)
        return a,b
    def zdelete_apply(self,b):
        j=self.r.claim(B,mod.ZELDA,self.r.observe(B,b))
        body="-\n"+"\n".join(n+"\t-" for n in j["deletes"])
        body+="\n"+"\n".join(n+"\t"+v["entry"]["sha256"] for n,v in j["changes"].items())
        self.r.ready(B,j["id"],body)
        files={f["name"]:f for f in b["files"] if f["name"] not in j["deletes"]}
        files.update({n:v["entry"] for n,v in j["changes"].items()})
        after=self.snap(B,*files.values(),title=mod.ZELDA)
        self.r.complete(B,j["id"],after)
        return after
    def test_zelda_removal_and_add_back(self):
        a,b=self.zsetup()
        a["files"]=[f for f in a["files"] if not f["name"].startswith("slot_01/")]
        self.r.observe(A,a);g=self.r.game(mod.ZELDA)
        self.assertEqual(len(g["tombstones"]),2)
        self.assertEqual(len(g["canonical"]),2)
        b=self.zdelete_apply(b);self.assertEqual(len(mod.entries(b)),2)
        self.assertEqual(self.r.game(mod.ZELDA)["applied"][B]["rev"],2)
        a["files"]+=self.zp(A,"slot_01",b"new")["files"];self.r.observe(A,a)
        self.assertFalse(g["tombstones"])
        b=self.zapply(B,b);self.assertEqual(len(mod.entries(b)),4)
    def test_zelda_partial_or_all_removal_blocks(self):
        a,b=self.zsetup()
        a["files"]=[f for f in a["files"] if f["name"]!="slot_01/caption.sav"]
        self.r.observe(A,a);self.assertIn("Inventory",self.r.game(mod.ZELDA)["blocked"])
    def test_zelda_mismatched_account_rejected(self):
        a=self.zp(A,"slot_00",b"A",(self.entry("account.sav",b"1","-"),))
        b=self.zp(B,"slot_00",b"B",(self.entry("account.sav",b"2","-"),))
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        with self.assertRaises(ValueError):self.r.enable_zelda_delete(mod.ZELDA,A,self.expected(mod.ZELDA))
    def test_zelda_behind_removal_conflict(self):
        a,b=self.zsetup()
        a["files"]=[f for f in a["files"] if not f["name"].startswith("slot_01/")]
        self.r.observe(A,a)
        b["files"]=[f for f in b["files"] if not f["name"].startswith("slot_00/")]
        self.r.observe(B,b);self.assertIn("Conflict",self.r.game(mod.ZELDA)["blocked"])
    def test_zelda_remove_while_other_offline(self):
        a,b=self.zsetup()
        a["files"]+=self.zp(A,"slot_02",b"new")["files"];self.r.observe(A,a)
        a["files"]=[f for f in a["files"] if not f["name"].startswith("slot_02/")]
        self.r.observe(A,a)
        sid=self.r.observe(B,b)
        with self.assertRaises(ValueError):self.r.claim(B,mod.ZELDA,sid)
        self.assertEqual(self.r.game(mod.ZELDA)["applied"][B]["rev"],3)
    def test_zelda_delete_not_complete_if_file_remains(self):
        a,b=self.zsetup()
        a["files"]=[f for f in a["files"] if not f["name"].startswith("slot_01/")]
        self.r.observe(A,a)
        j=self.r.claim(B,mod.ZELDA,self.r.observe(B,b))
        lines="-\n"+"\n".join(n+"\t-" for n in j["deletes"])
        self.r.ready(B,j["id"],lines)
        with self.assertRaises(ValueError):self.r.complete(B,j["id"],b)
        self.assertEqual(self.r.game(mod.ZELDA)["applied"][B]["rev"],1)

class DynamicHTTPTest(unittest.TestCase):
    def test_native_wire_and_zelda_removal_wire(self):
        import threading,urllib.request
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);tokens={A:"a"*64,B:"b"*64,"admin":"c"*64}
            for c,tok in tokens.items():(root/(c+".token")).write_text(tok)
            srv=mod.Server(("127.0.0.1",0),root)
            th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
            url="http://127.0.0.1:"+str(srv.server_address[1])
            def req(cid,method,path,body=None):
                q=urllib.request.Request(url+path,data=body,method=method,headers={"Authorization":"Bearer "+tokens[cid],"X-SaveProbe-Version":"1.3"})
                with urllib.request.urlopen(q,timeout=5) as f:return f.read().decode()
            def e(cid,n,data,meta):
                h=hashlib.sha256(data).hexdigest();req(cid,"PUT","/v1/blob/"+h,data);return {"name":n,"bytes":len(data),"sha256":h,"meta":meta}
            def snap(cid,t,files,rows=None,proof=False):
                obj={"console":cid,"uid":mod.USERS[cid],"title":t,"files":files}
                if rows is not None:obj["rows"]=rows
                if proof:obj["inventory_proof"]=True
                return req(cid,"POST","/v1/snapshot",mod.json.dumps(obj).encode()).strip()
            def enable(t,op):
                req("admin","POST","/admin/pause",b"{}")
                g=srv.repo.game(t)
                req("admin","POST","/admin/"+op,mod.json.dumps({"title":t,"source":A,"experimental":True,"expected":{c:o["id"] for c,o in g["observed"].items()}}).encode())
                req("admin","POST","/admin/resume",b"{}")
            try:
                t="PPSA12345"
                a=[e(A,"sdimg_slot0",fixture(b"A"),META),e(A,"sdimg_slot1",fixture(b"N"),META)]
                b=[e(B,"sdimg_slot0",fixture(b"B"),META)]
                snap(A,t,a,{f["name"]:DynamicTest.ROW for f in a})
                sid=snap(B,t,b,{"sdimg_slot0":DynamicTest.ROW})
                enable(t,"native-add")
                lines=req(B,"POST","/v1/claim/"+t+"/"+sid,b"").splitlines()
                self.assertEqual(len(lines),3);self.assertEqual(len(lines[1].split("\t")),7)
                self.assertEqual(lines[2].split("\t")[-1],DynamicTest.ROW)
                # Separate game: Zelda source has one fewer pair, authorized via separate opt-in.
                t=mod.ZELDA
                def pair(cid,n):return [e(cid,n+"/caption.sav",b"C","-"),e(cid,n+"/progress.sav",b"P","-")]
                a=pair(A,"slot_00")+[e(A,"account.sav",b"same","-")]
                b=pair(B,"slot_00")+pair(B,"slot_01")+[e(B,"account.sav",b"same","-")]
                snap(A,t,a);sid=snap(B,t,b);enable(t,"zelda-delete")
                lines=req(B,"POST","/v1/claim/"+t+"/"+sid,b"").splitlines()
                self.assertEqual(len([x for x in lines if x.endswith("\tDEL")]),2)
                self.assertEqual(len([x for x in lines[1:] if len(x.split("\t"))==7]),2)
                report=mod.json.loads(req("admin","GET","/admin/capabilities/"+t))
                self.assertEqual(len(report["differences"][B]["only_here"]),2)
                # PPR + native-delete wire uses a tagged header, actual old metadata
                # and the deletion descriptor; authenticated ELF can then attest readback.
                t="PPSA28101"
                a=[e(A,"sdimg_keep",ppr_fixture(b"L"),META)]
                b=[e(B,"sdimg_keep",ppr_fixture(b"R"),META),e(B,"sdimg_old",ppr_fixture(b"obsolete"),META)]
                snap(A,t,a,{f["name"]:DynamicTest.ROW for f in a},True)
                sid=snap(B,t,b,{f["name"]:DynamicTest.ROW for f in b},True)
                enable(t,"native-full")
                lines=req(B,"POST","/v1/claim/"+t+"/"+sid,b"").splitlines()
                self.assertTrue(lines[0].endswith("\tLEGACY"))
                delete=lines[-1].split("\t")
                self.assertEqual(delete,["sdimg_old",str(b[1]["bytes"]),"-",A,b[1]["sha256"],META,"-","DEL:"+DynamicTest.ROW])
                jid=lines[0].split("\t")[0]
                candidate=e(B,"sdimg_keep",ppr_fixture(b"resigned"),META)
                db=e(B,"sdimg_db",b"database","-")
                payload=(db["sha256"]+"\nsdimg_keep\t"+candidate["sha256"]+"\t"+"1"*64+"\t"+"2"*64+"\nsdimg_old\t-").encode()
                self.assertEqual(req(B,"POST","/v1/ready/"+jid,payload).strip(),"READY")
                result={"console":B,"uid":mod.USERS[B],"title":t,"files":[candidate],"inventory_proof":True,"rows":{"sdimg_keep":DynamicTest.ROW}}
                self.assertEqual(req(B,"POST","/v1/complete/"+jid,mod.json.dumps(result).encode()).strip(),"VERIFIED")
            finally:srv.shutdown();srv.server_close();th.join(timeout=3)

class HTTPTest(unittest.TestCase):
    def test_http_end_to_end(self):
        import threading
        import urllib.request
        import urllib.error
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            tokens={A:"a"*64,B:"b"*64,"admin":"c"*64}
            for cid, tok in tokens.items(): (root/(cid+".token")).write_text(tok)
            srv=mod.Server(("127.0.0.1",0),root)
            th=threading.Thread(target=srv.serve_forever,daemon=True); th.start()
            url="http://127.0.0.1:"+str(srv.server_address[1])
            def req(cid,method,path,body=None):
                q=urllib.request.Request(url+path,data=body,method=method,headers={"Authorization":"Bearer "+tokens[cid], "X-SaveProbe-Version":"1.3"})
                with urllib.request.urlopen(q,timeout=5) as f:return f.status,f.read()
            def upload(cid,data):
                sha=hashlib.sha256(data).hexdigest()
                req(cid,"PUT","/v1/blob/"+sha,data)
                return sha
            def snapshot(cid,sha,meta=META):
                return {"console":cid,"uid":mod.USERS[cid],"title":T,"files":[{"name":"sdimg_slot","bytes":2*65536,"sha256":sha,"meta":meta}]}
            try:
                unauth=urllib.request.Request(url+"/admin/status")
                with self.assertRaises(urllib.error.HTTPError):urllib.request.urlopen(unauth,timeout=5)
                legacy=urllib.request.Request(url+"/v1/work",headers={"Authorization":"Bearer "+tokens[A]})
                with self.assertRaises(urllib.error.HTTPError):urllib.request.urlopen(legacy,timeout=5)
                ash=upload(A,fixture(b"AAA"));bsh=upload(B,fixture(b"BBB"))
                a=snapshot(A,ash);b=snapshot(B,bsh)
                req(A,"POST","/v1/snapshot",mod.json.dumps(a).encode())
                req(B,"POST","/v1/snapshot",mod.json.dumps(b).encode())
                req("admin","POST","/admin/enable",mod.json.dumps({"title":T,"source":A,"expected":{c:d["id"] for c,d in srv.repo.game(T)["observed"].items()},"experimental":False}).encode())
                self.assertEqual(req(B,"GET","/v1/work")[1].strip(),T.encode())
                sid=req(B,"POST","/v1/snapshot",mod.json.dumps(b).encode())[1].decode().strip()
                body=req(B,"POST",f"/v1/claim/{T}/{sid}",b"")[1].decode()
                jid=body.splitlines()[0]
                self.assertEqual(req(B,"GET",f"/v1/job/{jid}/blob/{ash}")[1],fixture(b"AAA"))
                with self.assertRaises(urllib.error.HTTPError):req(A,"GET",f"/v1/job/{jid}/blob/{ash}")
                csh=upload(B,fixture(b"CCC"));db=upload(B,b"DB")
                req(B,"POST",f"/v1/ready/{jid}",f"{db}\nsdimg_slot\t{csh}".encode())
                req(B,"POST",f"/v1/complete/{jid}",mod.json.dumps(snapshot(B,csh)).encode())
                self.assertEqual(req(B,"GET","/v1/work")[1].strip(),b"")
                self.assertEqual(srv.repo.game(T)["applied"][B]["rev"],1)
                self.assertEqual(req(B,"GET","/v2/assessment")[1].strip(),b"READY")
                req(B,"POST","/v2/heartbeat",b"READY")
                assert mod.json.loads(req("admin","GET","/admin/status")[1])["agents"][B]["status"]=="READY"
                rows=mod.json.loads(req("admin","GET","/admin/history/"+T)[1])
                self.assertGreaterEqual(len(rows),2)
                x=rows[0]
                with self.assertRaises(urllib.error.HTTPError):req("admin","GET","/admin/archive/"+T+"/"+x["console"]+"/"+x["id"])
                req("admin","POST","/admin/pause",b"{}")
                data=req("admin","GET","/admin/archive/"+T+"/"+x["console"]+"/"+x["id"])[1]
                import io,zipfile
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    self.assertIsNone(z.testzip())
                    self.assertIn("manifest.json",z.namelist())
            finally:
                srv.shutdown();srv.server_close();th.join()

class FirstSaveTest(unittest.TestCase):
    setUp=Test.setUp
    tearDown=Test.tearDown
    entry=Test.entry
    snap=Test.snap
    rows=DynamicTest.rows
    candidate=DynamicTest.candidate
    expected=DynamicTest.expected
    ROW=DynamicTest.ROW
    title="PPSA12345"
    def source(self, ext=1):
        return self.rows(self.snap(A,self.entry("sdimg_slot0",fixture(b"A",ext)),title=self.title))
    def empty(self, proof=True):
        return {**self.snap(B,title=self.title),"rows":{},"empty_proof":proof}
    def policy(self):
        self.r.state["paused"]=True
        self.r.set_auto_first(True)
        self.r.state["paused"]=False
    def first(self):
        self.policy()
        a=self.source();b=self.empty()
        self.r.observe(A,a)
        self.assertIn(self.title,self.r.discovery(B))
        self.r.observe(B,b)
        self.assertEqual(self.r.game(self.title)["first_target"],B)
        self.assertEqual(self.r.work(B),[self.title])
        return a,b
    def test_auto_first_then_reverse(self):
        a,b=self.first()
        j=self.r.claim(B,self.title,self.r.observe(B,b))
        self.assertTrue(j["first"])
        f=self.candidate(j["changes"]["sdimg_slot0"]["entry"])
        db=self.entry("sdimg_db",b"db","-")
        self.r.ready(B,j["id"],db["sha256"]+"\nsdimg_slot0\t"+f["sha256"])
        b=self.rows(self.snap(B,f,title=self.title))
        self.r.complete(B,j["id"],b)
        self.assertNotIn("first_target",self.r.game(self.title))
        self.assertEqual(self.r.game(self.title)["applied"][B]["rev"],1)
        b["files"][0]=self.entry("sdimg_slot0",b"updated")
        self.r.observe(B,b)
        self.assertEqual(self.r.work(A),[self.title])
        j=self.r.claim(A,self.title,self.r.observe(A,a))
        self.assertFalse(j["first"])
    def test_no_proof_no_auto(self):
        self.policy();self.r.observe(A,self.source());self.r.observe(B,self.empty(False))
        self.assertFalse(self.r.game(self.title)["enabled"])
    def test_both_nonempty_no_auto(self):
        self.policy();self.r.observe(A,self.source());self.r.observe(B,self.rows(self.snap(B,self.entry("sdimg_slot0",b"B"),title=self.title)))
        self.assertFalse(self.r.game(self.title)["enabled"])
    def test_new_target_progress_blocks(self):
        self.first()
        self.r.observe(B,self.rows(self.snap(B,self.entry("sdimg_slot0",b"B"),title=self.title)))
        self.assertIn("Conflict",self.r.game(self.title)["blocked"])
        self.assertEqual(self.r.work(B),[])
    def test_proof_lost_blocks(self):
        self.first()
        self.r.observe(B,self.empty(False))
        self.assertEqual(self.r.work(B),[])
    def test_legacy_and_missing_row_remain_backup_only(self):
        self.policy();self.r.observe(A,self.source(0));self.r.observe(B,self.empty())
        self.assertFalse(self.r.game(self.title)["enabled"])
        self.r.observe(A,self.snap(A,self.entry("sdimg_other",b"A"),title=self.title))
        self.assertFalse(self.r.game(self.title)["enabled"])
    def test_existing_unpaired_not_auto_enrolled(self):
        self.r.observe(A,self.source())
        self.policy();self.r.observe(A,self.source());self.r.observe(B,self.empty())
        self.assertFalse(self.r.game(self.title)["enabled"])
        self.r.state["paused"]=True
        self.r.enable_first(self.title,A,self.expected(self.title))
        self.assertEqual(self.r.game(self.title)["first_target"],B)
    def test_false_proof_rejected(self):
        a=self.source();a["empty_proof"]=True
        with self.assertRaises(ValueError):self.r.observe(A,a)
    def test_first_cancel_requires_empty_proof(self):
        a,b=self.first();j=self.r.claim(B,self.title,self.r.observe(B,b))
        with self.assertRaises(ValueError):self.r.cancel_prepare(B,j["id"],self.empty(False))
        self.r.cancel_prepare(B,j["id"],b)
        self.assertFalse(self.r.game(self.title)["enabled"])
        self.assertNotIn("first_target",self.r.game(self.title))
    def test_first_candidate_wrong_data(self):
        a,b=self.first();j=self.r.claim(B,self.title,self.r.observe(B,b))
        f=self.entry("sdimg_slot0",b"unrelated")
        db=self.entry("sdimg_db",b"db","-")
        with self.assertRaises(ValueError):self.r.ready(B,j["id"],db["sha256"]+"\nsdimg_slot0\t"+f["sha256"])
        self.assertEqual(j["status"],"claimed")
    def test_pause_no_claim(self):
        a,b=self.first();self.r.state["paused"]=True
        with self.assertRaises(ValueError):self.r.claim(B,self.title,self.r.observe(B,b))
        self.assertFalse(self.r.work(B))

def ppr_fixture(data):
    h=bytearray(fixture(data,0))
    struct.pack_into("<H",h,0x1c,13)
    struct.pack_into("<I",h,0x24,1)
    h[0x800:0x808]=b"pfsSKKey"
    h[0x808]=1
    return bytes(h)

class FullModeTest(unittest.TestCase):
    setUp=Test.setUp
    tearDown=Test.tearDown
    entry=Test.entry
    snap=Test.snap
    rows=DynamicTest.rows
    candidate=DynamicTest.candidate
    expected=DynamicTest.expected
    ROW=DynamicTest.ROW
    t="PPSA28101"
    def snapshot(self,cid,*files,proof=True):
        return {**self.rows(self.snap(cid,*files,title=self.t)),"inventory_proof":proof}
    def db(self):
        return self.entry("sdimg_db",b"db","-")["sha256"]
    def enroll(self,a,b):
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        self.r.enable_native_full(self.t,A,self.expected(self.t))
        self.r.state["paused"]=False
    def legacy_pair(self):
        a=self.snapshot(A,self.entry("sdimg_slot",ppr_fixture(b"A")))
        b=self.snapshot(B,self.entry("sdimg_slot",ppr_fixture(b"B")))
        self.enroll(a,b)
        return a,b
    def ppr_candidate(self,f,key_change=False):
        data=bytearray((self.r.blobs/f["sha256"]).read_bytes())
        data[65536+10]^=1
        if key_change:data[0x809]^=1
        return self.entry(f["name"],bytes(data),f["meta"])
    def test_ppr_candidate_attestation_and_both_directions(self):
        a,b=self.legacy_pair()
        j=self.r.claim(B,self.t,self.r.observe(B,b))
        self.assertTrue(j["legacy"])
        c=self.ppr_candidate(j["changes"]["sdimg_slot"]["entry"])
        prefix=self.db()+"\nsdimg_slot\t"
        with self.assertRaisesRegex(ValueError,"readback"):
            self.r.ready(B,j["id"],prefix+c["sha256"])
        bad=self.ppr_candidate(j["changes"]["sdimg_slot"]["entry"],True)
        proof="\t"+"1"*64+"\t"+"2"*64
        with self.assertRaisesRegex(ValueError,"sealed-key"):
            self.r.ready(B,j["id"],prefix+bad["sha256"]+proof)
        self.r.ready(B,j["id"],prefix+c["sha256"]+proof)
        self.r.complete(B,j["id"],self.snapshot(B,c))
        b=self.snapshot(B,self.entry("sdimg_slot",ppr_fixture(b"B updated"),META2))
        self.r.observe(B,b)
        self.assertEqual(self.r.game(self.t)["latest"],2)
        j=self.r.claim(A,self.t,self.r.observe(A,a))
        self.assertTrue(j["legacy"])
    def test_ppr_wrong_header_and_protected_diff(self):
        a=self.snapshot(A,self.entry("sdimg_slot",fixture(b"A",0)))
        b=self.snapshot(B,self.entry("sdimg_slot",fixture(b"B",0)))
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        with self.assertRaisesRegex(ValueError,"Unsupported"):
            self.r.enable_native_full(self.t,A,self.expected(self.t))
    def test_ppr_actual_protection_bytes_rejected(self):
        h=bytearray(ppr_fixture(b"A"));h[0xc00]=1
        self.assertFalse(mod.legacy_header(h[:0x8c00],len(h)))
    def test_ppr_first_save_opt_in(self):
        self.r.state["paused"]=True
        self.r.set_auto_first(True,True);self.r.state["paused"]=False
        a=self.snapshot(A,self.entry("sdimg_slot",ppr_fixture(b"A")))
        b={**self.snapshot(B),"empty_proof":True}
        self.r.observe(A,a);self.r.observe(B,b)
        j=self.r.claim(B,self.t,self.r.observe(B,b))
        self.assertTrue(j["first"] and j["legacy"])
        c=self.ppr_candidate(j["changes"]["sdimg_slot"]["entry"])
        self.r.ready(B,j["id"],self.db()+"\nsdimg_slot\t"+c["sha256"]+"\t"+"1"*64+"\t"+"2"*64)
        self.r.complete(B,j["id"],self.snapshot(B,c))
        self.assertEqual(self.r.game(self.t)["applied"][B]["rev"],1)
    def test_ppr_failed_preparation_isolated(self):
        a,b=self.legacy_pair()
        j=self.r.claim(B,self.t,self.r.observe(B,b))
        self.r.cancel_prepare(B,j["id"],b)
        self.assertFalse(self.r.game(self.t)["enabled"])
        self.assertIsNone(self.r.game(self.t)["job"])
        self.assertEqual(self.r.assessment(B),"READY")
    def test_native_remove_initial_and_add(self):
        x=self.entry("sdimg_keep",b"A")
        y=self.entry("sdimg_old",b"B")
        z=self.entry("sdimg_new",b"C")
        a=self.snapshot(A,x,z);b=self.snapshot(B,x,y)
        self.enroll(a,b)
        j=self.r.claim(B,self.t,self.r.observe(B,b))
        self.assertEqual(set(j["deletes"]),{"sdimg_old"})
        self.assertEqual(set(j["changes"]),{"sdimg_keep","sdimg_new"})
        c={n:self.candidate(v["entry"]) for n,v in j["changes"].items()}
        body=self.db()+"\n"+"\n".join(n+"\t"+f["sha256"] for n,f in c.items())
        with self.assertRaisesRegex(ValueError,"Incomplete"):
            self.r.ready(B,j["id"],body)
        self.r.ready(B,j["id"],body+"\nsdimg_old\t-")
        with self.assertRaisesRegex(ValueError,"removal evidence"):
            self.r.complete(B,j["id"],self.snapshot(B,*c.values(),proof=False))
        with self.assertRaisesRegex(ValueError,"authorized result"):
            self.r.complete(B,j["id"],self.snapshot(B,*c.values(),y))
        self.r.complete(B,j["id"],self.snapshot(B,*c.values()))
        self.assertTrue((self.r.blobs/y["sha256"]).exists())
        self.assertEqual(self.r.game(self.t)["applied"][B]["rev"],1)
        # Delete only the newly added slot, without changing remaining bytes.
        a=self.snapshot(A,x)
        self.r.observe(A,a)
        b=self.snapshot(B,*c.values())
        j=self.r.claim(B,self.t,self.r.observe(B,b))
        self.assertFalse(j["changes"])
        self.assertEqual(set(j["deletes"]),{"sdimg_new"})
        self.r.ready(B,j["id"],self.db()+"\nsdimg_new\t-")
        self.r.complete(B,j["id"],self.snapshot(B,c["sdimg_keep"]))
        self.assertEqual(self.r.game(self.t)["applied"][B]["rev"],2)
    def test_native_delete_requires_both_proofs(self):
        x=self.entry("sdimg_keep",b"A");y=self.entry("sdimg_old",b"B")
        a=self.snapshot(A,x,proof=False);b=self.snapshot(B,x,y)
        self.r.observe(A,a);self.r.observe(B,b);self.r.state["paused"]=True
        with self.assertRaisesRegex(ValueError,"verified DB inventory"):
            self.r.enable_native_full(self.t,A,self.expected(self.t))
    def test_native_delete_missing_source_proof_blocks(self):
        x=self.entry("sdimg_keep",b"A");y=self.entry("sdimg_old",b"B")
        a=self.snapshot(A,x,y);b=self.snapshot(B,x,y)
        self.enroll(a,b)
        self.r.observe(A,self.snapshot(A,x,proof=False))
        self.assertIn("deletion evidence",self.r.game(self.t)["blocked"])
    def test_native_delete_all_blocks(self):
        x=self.entry("sdimg_keep",b"A")
        a=self.snapshot(A,x);b=self.snapshot(B,x)
        self.enroll(a,b)
        self.r.observe(A,self.snapshot(A))
        self.assertIn("deletion evidence",self.r.game(self.t)["blocked"])
    def test_native_delete_missing_target_proof_rejects_claim(self):
        x=self.entry("sdimg_keep",b"A");y=self.entry("sdimg_old",b"B")
        a=self.snapshot(A,x);b=self.snapshot(B,x,y)
        self.enroll(a,b);b=self.snapshot(B,x,y,proof=False)
        with self.assertRaisesRegex(ValueError,"destination DB inventory"):
            self.r.claim(B,self.t,self.r.observe(B,b))
        self.assertIsNone(self.r.game(self.t)["job"])
    def test_native_delete_local_only_never_removed(self):
        self.t=T
        x=self.entry("sdimg_keep",b"A");local=self.entry("sdimg_SAVEDATA00",b"old","-")
        a=self.snapshot(A,x);b=self.snapshot(B,x,local);self.enroll(a,b)
        j=self.r.claim(B,self.t,self.r.observe(B,b))
        self.assertFalse(j["deletes"])
    def test_ppr_cancel_after_authorization_blocked(self):
        a,b=self.legacy_pair()
        j=self.r.claim(B,self.t,self.r.observe(B,b))
        c=self.ppr_candidate(j["changes"]["sdimg_slot"]["entry"])
        self.r.ready(B,j["id"],self.db()+"\nsdimg_slot\t"+c["sha256"]+"\t"+"1"*64+"\t"+"2"*64)
        with self.assertRaises(ValueError):self.r.cancel_prepare(B,j["id"],b)


if __name__=="__main__": unittest.main()
