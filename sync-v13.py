#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""SaveProbe 1.3: existing PS5 slots, opt-in Zelda progress, NAS management."""
import copy
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import struct
import time
import tempfile
import zipfile
from pathlib import Path
from http.server import HTTPServer
from importlib.machinery import SourceFileLoader

base = SourceFileLoader("backup_base", str(Path(__file__).with_name("backup-base-v09.py"))).load_module()
USERS = base.USERS
HEX = base.HEX
TITLE = base.TITLE
NAME = base.NAME
ZELDA = "PPSA93339"
ZSLOT = re.compile(r"slot_[0-9]{2,6}/(?:caption|progress)\.sav\Z")
ZNAME = re.compile(r"(?:[a-zA-Z0-9_-]+/){0,6}[a-zA-Z0-9_-]+\.sav\Z")
META = re.compile(r"-?[0-9]{1,19}(?::(?:[0-9a-f]{2}){0,1024}){4}\Z")

def check(ok, msg):
    if not ok:
        raise ValueError(msg)

def active(title, name):
    if title == ZELDA:
        return bool(ZSLOT.fullmatch(name)) # account, options and unknown files are archive-only
    return not name.startswith("sdimg_sce_bu_") and not (title == "PPSA38500" and name == "sdimg_SAVEDATA00")

def entries(s):
    return {f["name"]: f for f in s["files"] if active(s["title"], f["name"])}

def slot_pairs(files):
    return bool(files) and all(
        {n.rsplit("/", 1)[0] + "/caption.sav", n.rsplit("/", 1)[0] + "/progress.sav"} <= set(files)
        for n in files)

def compatible(title, source, target):
    if title == ZELDA:
        return slot_pairs(source) and slot_pairs(target) and set(target) <= set(source) and all(
            f["meta"] == "-" and 0 < f["bytes"] <= 16*1024*1024 for f in (*source.values(), *target.values()))
    return bool(source) and set(source) == set(target) and all(
        valid_meta(f["meta"]) and valid_meta(target[n]["meta"]) and f["bytes"] == target[n]["bytes"] > 0
        for n, f in source.items())

def zelda_with_removals(source, target):
    return slot_pairs(source) and slot_pairs(target) and all(
        f["meta"] == "-" and 0 < f["bytes"] <= 16*1024*1024
        for f in (*source.values(), *target.values()))

def valid_meta(m):
    if not isinstance(m, str) or not META.fullmatch(m):
        return False
    p, *fields = m.split(":")
    if not -(2**63) <= int(p) < 2**63:
        return False
    try:
        values = [bytes.fromhex(f).decode("utf-8") for f in fields]
        return all("\0" not in v for v in values) and bool(values[-1]) and len(values[-1].encode()) <= 96
    except ValueError:
        return False

def valid_row(row, size):
    if not isinstance(row, str) or not re.fullmatch(r"[0-9]{1,10}(?::[0-9]{1,10}){4}", row):
        return False
    blocks, free, kib, system, convert = map(int, row.split(":"))
    return (size > 0 and size % 65536 == 0 and blocks == size // 65536
            and kib == size // 1024 and 0 <= free <= blocks
            and 0 <= system <= blocks and convert in (0, 1))

def native_superset(source, target, rows, target_rows):
    """Existing title, no deletes or resizes; require source evidence and a local template."""
    missing = set(source) - set(target)
    return (bool(target) and set(target) <= set(source)
            and all(valid_meta(f["meta"]) for f in source.values())
            and all(valid_meta(f["meta"]) and f["bytes"] == source[n]["bytes"] > 0 for n, f in target.items())
            and all(valid_row(rows.get(n), source[n]["bytes"]) for n in missing)
            and (not missing or any(valid_row(target_rows.get(n), f["bytes"]) for n, f in target.items())))

def legacy_header(h, size):
    if len(h) < 0x8c00:
        return False
    magic, version = struct.unpack_from("<QQ", h)
    bs, headers = struct.unpack_from("<II", h, 0x20)
    blocks = struct.unpack_from("<Q", h, 0x38)[0]
    return (magic == 2 and version == 20130315 and bs == 65536
            and blocks >= 2 and size == blocks * bs
            and struct.unpack_from("<H", h, 0x1c)[0] == 13 and headers == 1
            and struct.unpack_from("<I", h, 0x368)[0] == 0
            and not any(h[0xc00:0x8c00]) and h[0x800:0x808] == b"pfsSKKey")

def native_dynamic(source, target, rows, target_rows):
    """No whole-title deletion, no resizes. Each removal has an exact local row."""
    removed = set(target) - set(source)
    added = set(source) - set(target)
    common = set(source) & set(target)
    return (bool(source) and bool(target) and bool(common)
            and all(valid_meta(f["meta"]) for f in (*source.values(), *target.values()))
            and all(source[n]["bytes"] == target[n]["bytes"] > 0 for n in common)
            and all(valid_row(rows.get(n), source[n]["bytes"]) for n in added)
            and all(valid_row(target_rows.get(n), target[n]["bytes"]) for n in removed)
            and (not added or any(valid_row(target_rows.get(n), target[n]["bytes"]) for n in common)))

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

class Repository:
    def __init__(self, root, recovery_id=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs = self.root / "blobs"
        self.blobs.mkdir(exist_ok=True)
        self.path = self.root / "state.json"
        self.state = json.loads(self.path.read_text()) if self.path.exists() else {"schema": 1, "games": {}, "paused": False}
        check(self.state["schema"] == 1, "Unsupported state version")
        check(recovery_id is None or re.fullmatch(r"[0-9a-f]{32}", recovery_id), "Invalid recovery grant")
        self.recovery_id = recovery_id
        self._verified = {}
        self.agents = {}
        self.state.setdefault("auto_first", False)
        self.state.setdefault("auto_first_since", "")
        self.state.setdefault("auto_first_known", [])
        self.save()

    def save(self):
        try:
            base.atomic_json(self.path, self.state)
        except OSError:
            self.state["paused"] = True
            raise

    def verify_blob(self, sha, size=None, force=False):
        check(isinstance(sha, str) and HEX.fullmatch(sha), "Invalid hash")
        p = self.blobs / sha
        st = p.lstat()
        check(stat.S_ISREG(st.st_mode) and (size is None or st.st_size == size), "Missing or damaged blob")
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if force or self._verified.get(sha) != key:
            actual = base.digest_file(p)
            after = p.lstat()
            check(actual == sha and (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) == key, "Missing or damaged blob")
            if len(self._verified) >= 32768:
                self._verified.clear()
            self._verified[sha] = key

    def legacy_layout(self, f):
        self.verify_blob(f["sha256"], f["bytes"])
        with (self.blobs/f["sha256"]).open("rb") as src:
            return legacy_header(src.read(0x8c00), f["bytes"])

    def native_layout(self, files, legacy=False):
        # Match the protected-image guard in the existing ELF before granting a job.
        for n, f in files.items():
            self.verify_blob(f["sha256"], f["bytes"])
            with (self.blobs / f["sha256"]).open("rb") as src:
                h = src.read(0x36c)
            ok = len(h) == 0x36c
            if ok:
                magic, version = struct.unpack_from("<QQ", h)
                block_size = struct.unpack_from("<I", h, 0x20)[0]
                blocks = struct.unpack_from("<Q", h, 0x38)[0]
                ext = struct.unpack_from("<I", h, 0x368)[0]
                ok = (magic == 2 and version == 20130315 and block_size == 65536
                      and 0 < ext < blocks and f["bytes"] == blocks * 65536)
            if not ok and legacy and self.legacy_layout(f):
                ok = True
            if not ok:
                return ("Unsupported native PFS layout (fs_ext=0); backup only" if len(h)==0x36c and struct.unpack_from("<I",h,0x368)[0]==0 else "Unsupported native PFS layout: " + n + "; backup only")
        return ""

    def capabilities(self, title):
        check(isinstance(title,str) and TITLE.fullmatch(title) and title in self.state["games"], "Unknown title")
        g=self.state["games"][title]
        result = {"title":title,"consoles":{},"differences":{}}
        active_sets={}
        for cid, observed in g["observed"].items():
            snap=self.load(title,cid,observed["id"])
            files=entries(snap); active_sets[cid]=set(files)
            rows=self.rows(title,cid,observed["id"])
            info=[]
            for n,f in sorted(files.items()):
                self.verify_blob(f["sha256"],f["bytes"])
                if title==ZELDA:
                    info.append({"name":n,"size":f["bytes"],"layout":"Zelda pair","row":False})
                    continue
                with (self.blobs/f["sha256"]).open("rb") as h:
                    data=h.read(0x36c)
                ext=None;layout="unknown"; mode=None; headers=None; bs=None; blocks=None; legacy_candidate=False
                if len(data)==0x36c:
                    magic,version=struct.unpack_from("<QQ",data)
                    bs=struct.unpack_from("<I",data,0x20)[0]
                    blocks=struct.unpack_from("<Q",data,0x38)[0]
                    ext=struct.unpack_from("<I",data,0x368)[0]
                    mode=struct.unpack_from("<H",data,0x1c)[0]
                    headers=struct.unpack_from("<I",data,0x24)[0]
                    legacy_candidate=(magic==2 and version==20130315 and bs in (32768,65536) and blocks>=2 and blocks*bs==f["bytes"] and ext==0 and mode==13 and headers==1)
                    if legacy_candidate and self.legacy_layout(f):layout="PPR-kandidaat (64 KiB); fysieke SFO nog niet geverifieerd"
                    elif legacy_candidate:layout="Andere PPR-header; alleen back-up";legacy_candidate=False
                    elif magic==2 and version==20130315 and bs==65536 and blocks*bs==f["bytes"]:
                        if ext==0:layout="fs_ext=0: separate legacy/PPR assessment required"
                        elif 0<ext<blocks: layout="protected"
                info.append({"name":n,"size":f["bytes"],"layout":layout,"fs_ext":ext,"block_size":bs,"blocks":blocks,"mode":mode,"backup_headers":headers,"legacy_header_candidate":legacy_candidate,
                             "row":valid_row(rows.get(n),f["bytes"]),"metadata":valid_meta(f["meta"])})
            result["consoles"][cid]={"snapshot":observed["id"],"files":info,"archived_only":len(snap["files"])-len(files)}
        for cid in USERS:
            other=next(c for c in USERS if c!=cid)
            result["differences"][cid]={"only_here":sorted(active_sets.get(cid,set())-active_sets.get(other,set())),
                                        "other_observed":other in active_sets}
        return result

    def safe_native_diff(self, source, candidate):
        count = 0
        with (self.blobs/source).open("rb") as a, (self.blobs/candidate).open("rb") as b:
            pos = 0
            while x := a.read(256 * 1024):
                y = b.read(len(x))
                if len(x) != len(y):
                    return False
                if x != y:
                    for i,(l,r) in enumerate(zip(x,y)):
                        if l == r: continue
                        off = pos + i
                        if 0xc00 <= off < 0x8c20: count += 1
                        elif not 0xff00 <= off < 0x10000: return False
                pos += len(x)
            return count > 0 and not b.read(1)

    def isolate_layout(self, title, g, reason):
        check(not g["job"], "Cannot isolate an active transaction")
        base.atomic_json(self.root / "resolutions" / (secrets.token_hex(16)+".json"),
                         {"title": title, "before": copy.deepcopy(g), "reason": reason, "created": now()})
        g["enabled"] = False
        g["blocked"] = reason
        self.save()
        print("BACKUP ONLY", title, reason, flush=True)

    def verify_snapshot(self, snapshot):
        for f in snapshot["files"]:
            self.verify_blob(f["sha256"], f["bytes"], force=True)

    def snapshot(self, cid, obj):
        check(isinstance(obj, dict) and {"console","uid","title","files"} <= set(obj)
              and set(obj) <= {"console","uid","title","files","rows","empty_proof","inventory_proof"}, "Invalid snapshot")
        obj = copy.deepcopy(obj)
        rows = obj.pop("rows", {})
        inventory = obj.pop("inventory_proof", False)
        check(type(inventory) is bool and (not inventory or obj["title"] != ZELDA), "Invalid inventory proof")
        proof = obj.pop("empty_proof", False)
        check(type(proof) is bool and (not proof or (not obj["files"] and obj["title"] not in (ZELDA, "PPSA01651"))), "Invalid empty-target evidence")
        check(isinstance(rows, dict), "Invalid row descriptors")
        title = obj["title"]
        check(obj["console"] == cid and USERS[cid] == obj["uid"] and isinstance(title, str) and TITLE.fullmatch(title), "Wrong identity")
        files = obj["files"]
        check(isinstance(files, list) and len(files) <= base.MAX_FILES, "Invalid file count")
        names = set()
        total = 0
        for f in files:
            check(isinstance(f, dict) and set(f) == {"name", "bytes", "sha256", "meta"}, "Invalid entry")
            name, size, sha, meta = (f[k] for k in ("name", "bytes", "sha256", "meta"))
            check(isinstance(name, str) and (ZNAME if title == ZELDA else NAME).fullmatch(name) and name not in names, "Invalid entry name")
            check(type(size) is int and 0 <= size <= base.MAX_BYTES and (meta == "-" or valid_meta(meta)), "Invalid metadata")
            if title == ZELDA:
                check(meta == "-", "Custom save metadata")
            names.add(name)
            total += size
            check(total <= base.MAX_BYTES, "Snapshot size limit")
            self.verify_blob(sha, size)
        obj = copy.deepcopy(obj)
        obj["files"].sort(key=lambda f: f["name"])
        sid = hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        p = self.root / "snapshots" / title / cid / (sid + ".json")
        if not p.exists():
            base.atomic_json(p, {"snapshot_id": sid, "created_utc": now(), "snapshot": obj})
            print("SNAPSHOT COMMITTED", title, cid, len(files), sid, flush=True)
        else:
            check(json.loads(p.read_text())["snapshot"] == obj, "Snapshot mismatch")
        # Sidecar is not part of the old snapshot identity. Bind only descriptors
        # corresponding to this exact verified snapshot and source account.
        files_byname = entries(obj)
        check(title != ZELDA or not rows, "Custom save has no native rows")
        # Archive-only rows can be reported by the ELF; ignore them for creation.
        check(set(rows) <= names, "Row descriptor refers to unknown file")
        rows = {k:v for k,v in rows.items() if k in files_byname}
        check(all(valid_row(v, files_byname[k]["bytes"]) and valid_meta(files_byname[k]["meta"])
                  for k,v in rows.items()), "Invalid native row evidence")
        if rows:
            rp = self.root / "native-rows" / title / cid / (sid + ".json")
            if rp.exists():
                old_rows = json.loads(rp.read_text())
                # A changed descriptor with an identical image/metadata is ambiguous.
                check(all(k not in old_rows or old_rows[k] == v for k,v in rows.items()), "Row evidence changed without a new snapshot")
                rows = {**old_rows, **rows}
            base.atomic_json(rp, rows)
        return sid, obj

    def rows(self, title, cid, sid):
        check(TITLE.fullmatch(title) and cid in USERS and HEX.fullmatch(sid), "Invalid evidence identity")
        p = self.root / "native-rows" / title / cid / (sid + ".json")
        return json.loads(p.read_text()) if p.is_file() else {}

    def canonical_entry(self, title, cid, sid, name, entry, rev):
        out = {"entry": entry, "cid": cid, "rev": rev}
        row = self.rows(title, cid, sid).get(name)
        if row is not None and valid_row(row, entry["bytes"]):
            out["row"] = row
        return out

    def load(self, title, cid, sid):
        check(HEX.fullmatch(sid), "Invalid snapshot ID")
        p = self.root / "snapshots" / title / cid / (sid + ".json")
        obj = json.loads(p.read_text())["snapshot"]
        check(hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest() == sid, "Snapshot corrupted")
        return obj

    def game(self, title):
        return self.state["games"].setdefault(title, {"observed": {}, "enabled": False, "latest": 0, "applied": {}, "canonical": {}, "blocked": "", "job": None})

    def observe(self, cid, obj):
        proof = obj.get("empty_proof", False)
        inventory = obj.get("inventory_proof", False)
        sid, obj = self.snapshot(cid, obj)
        title = obj["title"]
        g = self.game(title)
        g["observed"][cid] = {"id": sid, "time": now(), "count": len(obj["files"]), "empty_proof": proof, "inventory_proof": inventory}
        if g["enabled"] and not g["blocked"] and not g["job"] and not self.state["paused"]:
            old = g["applied"][cid]
            previous = entries(self.load(title, cid, old["id"]))
            current = entries(obj)
            reason = self.native_layout(current, g.get("legacy",False)) if title != ZELDA else ""
            if reason:
                self.isolate_layout(title, g, reason)
            elif current != previous and old["rev"] != g["latest"]:
                g["blocked"] = "Conflict: changes on a behind console; both backups retained"
            elif title == ZELDA and g.get("zelda_delete") and not self.zelda_account_matches(title,cid,obj,old["id"]):
                g["blocked"] = "Zelda account.sav changed or missing; no deletion authorized"
            elif current == previous and not current and g.get("first_target") == cid and proof:
                pass
            elif title != ZELDA and g.get("native_delete") and set(previous)-set(current) and not (
                    inventory and native_dynamic(current, previous, self.rows(title,cid,sid), self.rows(title,cid,old["id"]))):
                g["blocked"] = "Inventory or allocation changed; native deletion evidence missing; backup retained"
            elif not (compatible(title, current, previous) or
                      (title != ZELDA and g.get("native_delete") and native_dynamic(
                       current, previous, self.rows(title,cid,sid), self.rows(title,cid,old["id"]))) or
                      (title == ZELDA and g.get("zelda_delete") and zelda_with_removals(current, previous)) or
                      (title != ZELDA and g.get("native_add") and native_superset(
                       current, previous, self.rows(title, cid, sid), self.rows(title, cid, sid)))):
                g["blocked"] = "Inventory or allocation changed; backup retained; manual review"
            elif current != previous:
                g["latest"] += 1
                changed = {n for n, f in current.items() if f != previous.get(n)}
                if title == ZELDA:
                    # Keep each game's progress/caption pair from the same observation.
                    changed = {n for n in current if n.rsplit("/", 1)[0] in {x.rsplit("/", 1)[0] for x in changed}}
                if (title == ZELDA and g.get("zelda_delete")) or g.get("native_delete"):
                    tombstones = g.setdefault("tombstones", {})
                    for n in set(previous) - set(current):
                        g["canonical"].pop(n, None)
                        tombstones[n] = {"cid": cid, "rev": g["latest"]}
                    for n in changed:
                        tombstones.pop(n, None)
                for n in changed:
                    g["canonical"][n] = self.canonical_entry(title, cid, sid, n, current[n], g["latest"])
                g["applied"][cid] = {"id": sid, "rev": g["latest"]}
                print("PUBLISHED", title, cid, g["latest"], flush=True)
            elif old["rev"] == g["latest"]:
                old["id"] = sid
        self.try_auto_first(title)
        self.save()
        return sid

    def set_auto_first(self, enabled, legacy=False):
        check(type(enabled) is bool and self.state["paused"], "Pause sync before changing first-save policy")
        check(type(legacy) is bool, "Invalid PPR policy")
        self.state["auto_first_legacy"] = enabled and legacy
        self.state["auto_first"] = enabled
        self.state["auto_first_since"] = now() if enabled else ""
        self.state["auto_first_known"] = sorted(self.state["games"]) if enabled else []
        self.save()

    def first_eligible(self, title, source, legacy=False):
        g = self.game(title)
        target = next(c for c in USERS if c != source)
        check(title not in (ZELDA, "PPSA01651") and not g["enabled"] and not g["latest"] and not g["blocked"] and not g["job"],
              "Only a never-enrolled native game")
        check(set(g["observed"]) == set(USERS), "Both consoles need a fresh observation")
        a, b = (self.load(title, c, g["observed"][c]["id"]) for c in (source, target))
        check(g["observed"][target].get("empty_proof") is True and not b["files"], "Target title directory and DB must be absent")
        files = entries(a)
        check(bool(files), "No source saves")
        rows = self.rows(title, source, g["observed"][source]["id"])
        check(all(valid_row(rows.get(n), f["bytes"]) and valid_meta(f["meta"]) for n,f in files.items()),
              "Missing source row evidence")
        check(not (reason := self.native_layout(files, legacy)), reason)
        self.verify_snapshot(a)
        return g, files, target

    def enable_first(self, title, source, expected, legacy=False):
        check(self.state["paused"] and title in self.state["games"] and source in USERS, "Pause sync first")
        g, a, target = self.first_eligible(title, source, legacy)
        check(expected == {c:v["id"] for c,v in g["observed"].items()}, "Snapshots changed")
        self.start_first(title, source, g, a, target, legacy)

    def start_first(self, title, source, g, a, target, legacy=False):
        base.atomic_json(self.root/"resolutions"/(secrets.token_hex(16)+".json"),
                         {"title":title,"source":source,"before":copy.deepcopy(g),"created":now(),"first_target":target})
        g["native_add"] = True
        g["first_target"] = target
        if legacy: g["legacy"] = True
        self.make_leading(title, source, g, a)
        print("FIRST SAVE ENROLLED", title, source, target, flush=True)

    def try_auto_first(self, title):
        if self.state["paused"] or not self.state["auto_first"]:
            return
        g = self.game(title)
        if g["enabled"] or g["latest"] or g["blocked"] or g["job"] or title in (ZELDA, "PPSA01651") or title in self.state["auto_first_known"]:
            return
        # Both consoles must have reported after the opt-in. Never elect a
        # winner between two consoles that already have game progress.
        since = self.state["auto_first_since"]
        if not since or set(g["observed"]) != set(USERS) or any(v["time"] < since for v in g["observed"].values()):
            return
        for source in USERS:
            try:
                game, a, target = self.first_eligible(title, source, self.state.get("auto_first_legacy",False))
            except ValueError:
                continue
            self.start_first(title, source, game, a, target, self.state.get("auto_first_legacy",False))
            break

    def discovery(self, cid):
        other = next(c for c in USERS if c != cid)
        return sorted(t for t,g in self.state["games"].items()
                      if t not in (ZELDA,"PPSA01651") and not g["enabled"] and not g["latest"] and not g["blocked"] and not g["job"]
                      and g["observed"].get(other,{}).get("count",0)>0
                      and (cid not in g["observed"] or (self.state["auto_first"] and g["observed"][cid].get("time","") < self.state["auto_first_since"])))

    def pair(self, title, source, expected=None, native_add=False, zelda_delete=False, legacy=False, native_delete=False):
        check(isinstance(title, str) and TITLE.fullmatch(title) and source in USERS, "Unsupported selection")
        g = self.game(title)
        check(set(g["observed"]) == set(USERS), "Both consoles need a verified snapshot")
        if expected is not None:
            check(expected == {cid: v["id"] for cid, v in g["observed"].items()}, "Snapshots changed; refresh and review again")
        snaps = {cid: self.load(title, cid, v["id"]) for cid, v in g["observed"].items()}
        target = next(cid for cid in USERS if cid != source)
        a = entries(snaps[source])
        b = entries(snaps[target])
        if native_delete and set(b)-set(a):
            check(all(g["observed"][c].get("inventory_proof") is True for c in USERS),
                  "Both consoles need a fresh verified DB inventory")
        check(compatible(title, a, b) or
              (title != ZELDA and native_delete and native_dynamic(a,b,
                 self.rows(title, source, g["observed"][source]["id"]), self.rows(title,target,g["observed"][target]["id"]))) or
              (title == ZELDA and zelda_delete and zelda_with_removals(a, entries(snaps[target]))) or
              (title != ZELDA and native_add and native_superset(a, entries(snaps[target]),
                self.rows(title, source, g["observed"][source]["id"]),
                self.rows(title, target, g["observed"][target]["id"]))),
              "Different active inventories, missing verified native row evidence or unsupported metadata; no overwrite")
        for snap in snaps.values():
            self.verify_snapshot(snap)
        if title != ZELDA:
            for snap in snaps.values():
                check(not (reason := self.native_layout(entries(snap), legacy)), reason)
        return g, a

    def make_leading(self, title, source, g, a):
        rev = g["latest"] + 1
        g["enabled"] = True
        g["latest"] = rev
        g["applied"] = {cid: {"rev": rev if cid == source else rev-1, "id": g["observed"][cid]["id"]} for cid in USERS}
        g["canonical"] = {n: self.canonical_entry(title, source, g["observed"][source]["id"], n, f, rev) for n, f in a.items()}
        if (title == ZELDA and g.get("zelda_delete")) or g.get("native_delete"):
            other = next(cid for cid in USERS if cid != source)
            old = entries(self.load(title, other, g["observed"][other]["id"]))
            g["tombstones"] = {n:{"cid":source,"rev":rev} for n in set(old)-set(a)}
        g["blocked"] = ""
        self.save()

    def enable(self, title, source, expected=None, experimental=False):
        check(title != ZELDA or experimental, "Zelda requires explicit experimental opt-in")
        g, a = self.pair(title, source, expected)
        check(not g["enabled"] and not g["job"] and (not g["blocked"] or g["blocked"].startswith("Experimental preparation cancelled")), "Already enrolled or blocked")
        if g["blocked"].startswith("Experimental preparation cancelled"):
            base.atomic_json(self.root/"resolutions"/(secrets.token_hex(16)+".json"),
                             {"title":title,"source":source,"before":copy.deepcopy(g),"created":now()})
            g.pop("native_add",None);g.pop("zelda_delete",None);g.pop("tombstones",None);g.pop("first_target",None)
        self.make_leading(title, source, g, a)

    def enable_native_add(self, title, source, expected):
        check(title != ZELDA and title != "PPSA01651", "Native slot creation not applicable")
        check(self.state["paused"], "Pause sync before enabling experimental additions")
        g, a = self.pair(title, source, expected, native_add=True)
        check(not g.get("first_target") and not g["job"] and (not g["blocked"] or g["blocked"].startswith(("Conflict:", "Inventory or allocation changed","Experimental preparation cancelled"))),
              "Cannot override an unresolved transfer or unsupported layout")
        check(all(self.rows(title, c, g["observed"][c]["id"]) for c in USERS),
              "Both consoles need fresh 1.3 row evidence; load both ELFs")
        base.atomic_json(self.root / "resolutions" / (secrets.token_hex(16)+".json"),
                         {"title": title, "source": source, "before": copy.deepcopy(g), "created": now(), "native_add": True})
        g["native_add"] = True
        self.make_leading(title, source, g, a)

    def enable_native_full(self, title, source, expected, legacy=True):
        check(title not in (ZELDA,"PPSA01651") and self.state["paused"], "Pause sync first")
        g, a = self.pair(title, source, expected, native_add=True, legacy=legacy, native_delete=True)
        check(not g.get("first_target") and not g["job"] and (not g["blocked"] or
             g["blocked"].startswith(("Unsupported native PFS layout", "Conflict:", "Inventory or allocation changed", "Experimental preparation cancelled"))),
             "Cannot override an unresolved transfer")
        # Never elect a new winner silently. Explicit snapshot IDs and verified backups.
        base.atomic_json(self.root/"resolutions"/(secrets.token_hex(16)+".json"),
                         {"title":title,"source":source,"before":copy.deepcopy(g),"created":now(),"legacy":legacy,"native_delete":True})
        g["native_add"] = True
        g["legacy"] = legacy
        g["native_delete"] = True
        self.make_leading(title, source, g, a)

    @staticmethod
    def account(s):
        return next((f for f in s["files"] if f["name"]=="account.sav"),None)

    def zelda_account_matches(self,title,cid,obj,sid):
        a,b=self.account(obj),self.account(self.load(title,cid,sid))
        return bool(a and a==b)

    def enable_zelda_delete(self, title, source, expected):
        check(title == ZELDA and self.state["paused"], "Only Zelda; pause sync before enabling experimental removals")
        g, a = self.pair(title, source, expected, zelda_delete=True)
        accounts=[self.account(self.load(title,c,g["observed"][c]["id"])) for c in USERS]
        check(accounts[0] and accounts[0]==accounts[1],"Zelda account.sav differs or is missing; removal disabled")
        check(not g["job"] and (not g["blocked"] or g["blocked"].startswith(("Conflict:", "Inventory or allocation changed","Experimental preparation cancelled"))),
              "Cannot override an unresolved transfer")
        base.atomic_json(self.root / "resolutions" / (secrets.token_hex(16)+".json"),
                         {"title": title, "source": source, "before": copy.deepcopy(g), "created": now(), "zelda_delete": True})
        g["zelda_delete"] = True
        self.make_leading(title, source, g, a)

    def resolve(self, title, source, expected):
        check(not self.game(title).get("first_target"), "First-save conflict: retained backups; manual review required")
        g, a = self.pair(title, source, expected, native_add=self.game(title).get("native_add", False),
                         zelda_delete=self.game(title).get("zelda_delete",False), legacy=self.game(title).get("legacy",False),
                         native_delete=self.game(title).get("native_delete",False))
        check(g["enabled"] and not g["job"] and g["blocked"].startswith(("Conflict:", "Inventory or allocation changed")), "Cannot resolve an interrupted or unrecognized job")
        if title==ZELDA and g.get("zelda_delete"):
            accounts=[self.account(self.load(title,c,g["observed"][c]["id"])) for c in USERS]
            check(accounts[0] and accounts[0]==accounts[1],"Zelda account mismatch")
        record = {"title": title, "source": source, "before": copy.deepcopy(g), "created": now()}
        base.atomic_json(self.root / "resolutions" / (secrets.token_hex(16)+".json"), record)
        self.make_leading(title, source, g, a)

    def disable_experimental(self,title):
        check(TITLE.fullmatch(title) and title in self.state["games"] and self.state["paused"],"Pause sync first")
        g=self.state["games"][title]
        check(g.get("native_add") or g.get("zelda_delete"),"No experimental mode")
        check(not g["job"] and not g["blocked"] and all(g["applied"].get(c,{}).get("rev")==g["latest"] for c in USERS),
              "Complete both revisions first")
        for c in USERS:
            check(entries(self.load(title,c,g["observed"][c]["id"]))==entries(self.load(title,c,g["applied"][c]["id"])),
                  "Unpublished changes; resume and review")
        if g.get("legacy"):
            for c in USERS:
                check(not self.native_layout(entries(self.load(title,c,g["observed"][c]["id"]))),
                      "Legacy/PPR sync requires its experimental mode")
        g.pop("native_add",None);g.pop("native_delete",None);g.pop("legacy",None);g.pop("zelda_delete",None);g.pop("tombstones",None);g.pop("first_target",None)
        self.save()

    def assessment(self, cid):
        if self.state["paused"]:
            return "PAUSED"
        for g in self.state["games"].values():
            if g["enabled"] and (g["blocked"] or g["job"]):
                return "BLOCKED" if g["blocked"] else "WAIT"
        return "PENDING" if self.work(cid) else "READY"

    def history(self, title):
        check(TITLE.fullmatch(title), "Invalid title")
        out = []
        for cid in USERS:
            for p in (self.root / "snapshots" / title / cid).glob("*.json"):
                obj = json.loads(p.read_text())
                out.append({"id": p.stem, "console": cid, "time": obj["created_utc"], "count": len(obj["snapshot"]["files"])})
        return sorted(out, key=lambda x:x["time"], reverse=True)[:500]

    def work(self, cid):
        if self.state["paused"]:
            return []
        return [t for t, g in sorted(self.state["games"].items()) if g["enabled"] and not g["blocked"] and not g["job"] and g["applied"][cid]["rev"] < g["latest"]]

    def claim(self, cid, title, sid):
        check(title in self.work(cid), "No available work")
        g = self.game(title)
        old = g["applied"][cid]
        check(g["observed"][cid]["id"] == sid, "Not latest observation")
        s = self.load(title, cid, sid)
        before = entries(s)
        check(before == entries(self.load(title, cid, old["id"])), "Target diverged")
        first = g.get("first_target") == cid
        if first:
            check(not before and not s["files"] and g["observed"][cid].get("empty_proof") is True, "Missing fresh empty-target evidence")
        changes = {n: v for n, v in g["canonical"].items() if v["rev"] > old["rev"] and v["cid"] != cid}
        deletes = {}
        if title == ZELDA:
            if g.get("zelda_delete"):
                check(self.zelda_account_matches(title,cid,s,old["id"]), "Zelda account mismatch")
                deletes = {n:{**v,"entry":before[n]} for n,v in g.get("tombstones",{}).items()
                           if v["rev"] > old["rev"] and v["cid"] != cid and n in before}
            merged = {n:f for n,f in before.items() if n not in deletes}
            merged.update({n: v["entry"] for n,v in changes.items()})
            if not changes and not deletes:
                check(merged == {n:v["entry"] for n,v in g["canonical"].items()}, "No authorized delta")
                old.update({"rev":g["latest"],"id":sid})
                self.save()
                raise ValueError("Already matches latest revision")
            check(compatible(title, merged, before) or
                  (g.get("zelda_delete") and zelda_with_removals(merged,before)), "Unsafe Zelda delta")
            check(not set(changes)&set(deletes) and (not deletes or slot_pairs(deletes)), "Incomplete deletion pair")
            check(set(merged) == set(g["canonical"]), "Zelda inventory differs from canonical")
        else:
            if g.get("native_delete"):
                deletes = {n:{**v,"entry":before[n]} for n,v in g.get("tombstones",{}).items()
                           if v["rev"] > old["rev"] and v["cid"] != cid and n in before}
                if deletes:
                    check(g["observed"][cid].get("inventory_proof") is True, "Fresh destination DB inventory required")
                    rr=self.rows(title,cid,sid)
                    for n,v in deletes.items():
                        check(valid_row(rr.get(n),before[n]["bytes"]), "Missing removal row evidence")
                        v["row"]=rr[n]
            if not changes and not deletes and g.get("native_delete"):
                check(set(before)==set(g["canonical"]), "No authorized native delta")
                old.update({"rev":g["latest"],"id":sid})
                self.save()
                raise ValueError("Already matches latest revision")
            check(changes or deletes, "Invalid delta")
            merged = {n:f for n,f in before.items() if n not in deletes}
            merged.update({n:v["entry"] for n,v in changes.items()})
            if deletes:
                check(not set(changes)&set(deletes) and set(merged)==set(g["canonical"]) and
                      native_dynamic(merged,before,{n:v.get("row") for n,v in changes.items()},self.rows(title,cid,sid)), "Unsafe native delta")
            elif set(changes) <= set(before):
                check(compatible(title, merged, before), "Unsafe delta")
            else:
                if not ((first and set(changes)==set(g["canonical"]) and all(valid_row(v.get("row"),v["entry"]["bytes"]) and valid_meta(v["entry"]["meta"]) for v in changes.values())) or
                        (g.get("native_add") and native_superset(merged, before, {n:v.get("row") for n,v in changes.items()}, self.rows(title, cid, sid)))):
                    g["blocked"]="Inventory or allocation changed; missing verified native row evidence; no write"
                    self.save()
                    raise ValueError(g["blocked"])
        for v in changes.values():
            self.verify_blob(v["entry"]["sha256"], v["entry"]["bytes"], force=True)
        if title != ZELDA:
            reason = self.native_layout(before, g.get("legacy",False)) or self.native_layout({n:v["entry"] for n,v in changes.items()}, g.get("legacy",False))
            if reason:
                self.isolate_layout(title, g, reason)
                raise ValueError(reason)
        job = {"id": secrets.token_hex(16), "cid": cid, "title": title, "before": sid, "to": g["latest"], "changes": changes, "deletes": deletes, "status": "claimed", "created": now(), "first": first, "legacy": g.get("legacy",False)}
        g["job"] = job
        self.save()
        print("CLAIMED", title, cid, job["id"], flush=True)
        return job

    def job(self, cid, jid):
        for g in self.state["games"].values():
            j = g["job"]
            if j and j["id"] == jid and j["cid"] == cid:
                return g, j
        raise ValueError("No matching job")

    def ready(self, cid, jid, body):
        g, j = self.job(cid, jid)
        check(j["status"] == "claimed" and not self.state["paused"], "Job not permitted")
        lines = body.splitlines()
        if j["title"] == ZELDA:
            check(lines and lines[0] == "-", "Expected verified filesystem backup")
        else:
            check(lines and HEX.fullmatch(lines[0]), "Recovery DB hash required")
            self.verify_blob(lines[0], force=True)
        self.verify_snapshot(self.load(j["title"], cid, j["before"]))
        candidates, removals, ppr_evidence = {}, set(), {}
        for line in lines[1:]:
            parts = line.split("\t")
            check(len(parts) in (2,4), "Invalid candidate record")
            n, sha = parts[:2]
            if len(parts)==4:
                check(n in j["changes"] and n not in ppr_evidence and all(HEX.fullmatch(v) for v in parts[2:]), "Invalid PPR readback evidence")
                ppr_evidence[n]=parts[2:]
            if n in j.get("deletes",{}):
                check(sha == "-" and n not in removals, "Invalid removal authorization")
                removals.add(n)
            else:
                check(n in j["changes"] and n not in candidates and HEX.fullmatch(sha), "Invalid candidate")
                candidates[n] = sha
        check(set(candidates) == set(j["changes"]) and removals == set(j.get("deletes",{})), "Incomplete candidates or removals")
        if j["title"] == ZELDA:
            check(all(sha == j["changes"][n]["entry"]["sha256"] for n, sha in candidates.items()), "Zelda candidates must be byte-identical")
        if j["title"] != ZELDA:
            old = entries(self.load(j["title"], cid, j["before"]))
            for n, sha in candidates.items():
                f = j["changes"][n]["entry"]
                legacy = self.legacy_layout(f)
                if legacy:
                    check(j.get("legacy") and n in ppr_evidence, "PPR physical SFO readback required")
                    self.verify_blob(sha, f["bytes"], force=True)
                    check(sha != f["sha256"] and self.legacy_layout({**f,"sha256":sha}), "PPR candidate geometry invalid")
                    with (self.blobs/f["sha256"]).open("rb") as x, (self.blobs/sha).open("rb") as y:
                        a,b=x.read(0x860),y.read(0x860)
                    check(a[0x800:0x860]==b[0x800:0x860], "PPR sealed-key region changed")
                    continue
                check(n not in ppr_evidence, "Unexpected PPR evidence")
                if n in old:
                    continue
                # Before a live new slot is created the NAS must possess the
                # candidate and independently verify the narrowly allowed diff.
                self.verify_blob(sha, f["bytes"], force=True)
                self.verify_blob(f["sha256"], f["bytes"], force=True)
                check(not self.native_layout({n:{**f,"sha256":sha}}), "Unsupported candidate geometry")
                check(self.safe_native_diff(f["sha256"], sha), "Unexpected candidate changes")
        check(j["title"] != ZELDA or not ppr_evidence, "Unexpected PPR evidence")
        j.update({"status": "ready", "db_backup": lines[0], "candidates": candidates, "ppr_evidence":ppr_evidence})
        self.save()

    def complete(self, cid, jid, obj):
        g, j = self.job(cid, jid)
        check(j["status"] == "ready" and obj["title"] == j["title"], "Job not ready")
        inventory = obj.get("inventory_proof",False)
        sid, obj = self.snapshot(cid, obj)
        before = self.load(j["title"], cid, j["before"])
        expected = {f["name"]: copy.deepcopy(f) for f in before["files"]}
        for n in j.get("deletes",{}):
            check(n in expected and (j["title"] == ZELDA or (g.get("native_delete") and inventory is True)), "Missing verified removal evidence")
            del expected[n]
        for n, c in j["changes"].items():
            if j["title"] == ZELDA:
                expected[n] = copy.deepcopy(c["entry"])
            else:
                if n not in expected:
                    check(valid_row(c.get("row"), c["entry"]["bytes"]), "Missing addition evidence")
                    expected[n] = copy.deepcopy(c["entry"])
                    check(self.rows(j["title"], cid, sid).get(n) == c["row"], "New native row was not verified")
                expected[n]["sha256"] = j["candidates"][n]
                expected[n]["meta"] = c["entry"]["meta"]
        check(expected == {f["name"]: f for f in obj["files"]}, "Final snapshot differs from authorized result")
        # Save immutable journal before publishing state. An interrupted write leaves a conservative blocked job.
        j.update({"status": "committed", "after": sid, "completed": now()})
        base.atomic_json(self.root / "jobs" / (jid + ".json"), j)
        g["applied"][cid] = {"id": sid, "rev": j["to"]}
        g["observed"][cid] = {"id": sid, "time": now(), "count": len(obj["files"]), "inventory_proof":inventory}
        g["job"] = None
        if j.get("first"): g.pop("first_target", None)
        self.save()
        print("SYNC VERIFIED", j["title"], cid, j["to"], flush=True)

    def cancel_prepare(self,cid,jid,obj):
        g,j=self.job(cid,jid)
        check(j["status"]=="claimed" and obj["title"]==j["title"],"Already authorized or wrong job; recovery required")
        old=entries(self.load(j["title"],cid,j["before"]))
        check(j["title"] == ZELDA or bool(j.get("deletes")) or j.get("legacy") or bool(set(j["changes"])-set(old)),
              "Only experimental preparation can be cancelled")
        check(not j.get("first") or obj.get("empty_proof") is True, "Missing verified empty-target evidence")
        sid,snap=self.snapshot(cid,obj)
        check(sid==j["before"],"Original full snapshot no longer matches")
        self.verify_snapshot(snap)
        record=copy.deepcopy(j)
        record.update({"status":"cancelled_before_authorization","after":sid,"completed":now(),"reason":"No authorized writes; entire target snapshot matches"})
        base.atomic_json(self.root/"jobs"/(jid+".json"),record)
        g["observed"][cid]={"id":sid,"time":now(),"count":len(snap["files"])}
        g["job"]=None
        g["enabled"]=False
        g.pop("legacy",None);g.pop("native_delete",None);g.pop("native_add",None);g.pop("zelda_delete",None);g.pop("tombstones",None);g.pop("first_target",None)
        g["blocked"]="Experimental preparation cancelled; target unchanged; backup only"
        self.save()
        print("PREPARATION CANCELLED; TARGET UNCHANGED",j["title"],cid,flush=True)

    def recover_zelda(self, cid, jid, obj):
        # A narrowly scoped administrator-supplied grant for a specific old
        # interrupted job. This is cancellation, never permission to write.
        check(self.state["paused"] and self.recovery_id == jid and
              obj.get("title") == ZELDA, "No paused Zelda recovery grant")
        g = self.state["games"][ZELDA]
        journal = self.root / "jobs" / (jid + ".json")
        j = g["job"]
        if not j:
            # Idempotent acknowledgement if server committed but the client
            # lost the response before removing its local marker.
            check(journal.is_file() and not g["enabled"] and
                  g["blocked"].startswith("Experimental preparation cancelled"),
                  "No matching blocked recovery")
            j = json.loads(journal.read_text())
            check(j["status"] == "cancelled_verified_unchanged", "Wrong recovery journal")
        else:
            check(j["status"] == "blocked" and g["blocked"].startswith("Interrupted transfer"), "Job not blocked")
        check(j["cid"] == cid and j["id"] == jid and j["title"] == ZELDA, "Wrong recovery identity")
        before = self.load(ZELDA, cid, j["before"])
        self.verify_snapshot(before)
        sid, actual = self.snapshot(cid, obj)
        check(sid == j["before"] and actual == before, "Live Zelda files differ from original backup; no recovery")
        self.verify_snapshot(actual)
        for v in j["changes"].values():
            self.verify_blob(v["entry"]["sha256"], v["entry"]["bytes"], force=True)
        if g["job"]:
            record = copy.deepcopy(j)
            record.update({"status":"cancelled_verified_unchanged","after":sid,"completed":now(),
                           "reason":"Explicit paused recovery: complete target snapshot equals original backup; no retry"})
            if journal.exists():
                old = json.loads(journal.read_text())
                check({k:v for k,v in old.items() if k != "completed"} ==
                      {k:v for k,v in record.items() if k != "completed"}, "Recovery journal collision")
            else:
                base.atomic_json(journal, record)
            original = copy.deepcopy(g)
            g["observed"][cid] = {"id": sid, "time": now(), "count": len(actual["files"])}
            g["job"] = None
            g["enabled"] = False
            g.pop("zelda_delete",None);g.pop("tombstones",None)
            g["blocked"] = "Experimental preparation cancelled; target unchanged; backup only"
            try:
                self.save()
            except OSError:
                self.state["games"][ZELDA] = original
                raise
        else:
            self.save()  # never acknowledge a recovery without durable state
        print("ZELDA RECOVERY VERIFIED; TARGET UNCHANGED; BACKUP ONLY", cid, jid, flush=True)

    def fail(self, cid, jid):
        g, j = self.job(cid, jid)
        j["status"] = "blocked"
        g["blocked"] = "Interrupted transfer; recovery retained; no automatic retry"
        self.save()

class Handler(base.Handler):
    def authorized(self):
        actual = self.headers.get("Authorization", "")
        for cid, token in self.server.tokens.items():
            if hmac.compare_digest(actual, "Bearer " + token):
                self.cid = cid
                if cid != "admin" and self.headers.get("X-SaveProbe-Version") != "1.3":
                    self.reply(409, "Load SaveProbe 1.3 ELF; old clients paused")
                    return False
                return True
        self.reply(401)
        return False

    def send_bytes(self, data, kind):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(data)

    def archive(self, title, cid, sid):
        check(TITLE.fullmatch(title) and cid in USERS and HEX.fullmatch(sid), "Invalid archive")
        check(self.server.repo.state["paused"] and not any(g["job"] for g in self.server.repo.state["games"].values()), "Pause sync and wait until all jobs are complete before exporting history")
        snap = self.server.repo.load(title, cid, sid)
        self.server.repo.verify_snapshot(snap)
        with tempfile.TemporaryFile(dir=self.server.root) as out:
            with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as z:
                z.writestr("manifest.json", json.dumps(snap, indent=2))
                for f in snap["files"]:
                    name = f["name"]
                    check((ZNAME if title == ZELDA else NAME).fullmatch(name), "Unsafe name")
                    z.write(self.server.repo.blobs/f["sha256"], "saves/"+name)
            size = out.tell(); out.seek(0)
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="{title}-{cid}-{sid[:12]}.zip"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(size))
            self.send_header("Connection", "close")
            self.end_headers(); self.close_connection = True
            while block := out.read(256*1024):
                self.wfile.write(block)


    def do_GET(self):
        if self.path == "/":
            self.send_bytes(Path(__file__).with_name("dashboard.html").read_bytes(), "text/html; charset=utf-8")
            return
        if self.path == "/health":
            try:
                self.reply(200, "SAVEPROBE 1.3 READY")
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if not self.authorized():
            return
        try:
            if self.path == "/admin/status" and self.cid == "admin":
                self.reply(200, json.dumps({**self.server.repo.state, "agents": self.server.repo.agents, "experimental_native_available": self.server.experimental_native}, indent=2))
                return
            if self.cid == "admin":
                parts = self.path.split("/")
                if len(parts) == 4 and parts[1:3] == ["admin", "capabilities"]:
                    self.reply(200,json.dumps(self.server.repo.capabilities(parts[3])))
                    return
                if len(parts) == 4 and parts[1:3] == ["admin", "history"]:
                    self.reply(200, json.dumps(self.server.repo.history(parts[3])))
                    return
                if len(parts) == 6 and parts[1:3] == ["admin", "archive"]:
                    self.archive(*parts[3:])
                    return
            check(self.cid in USERS, "Console only")
            if self.path == "/v2/assessment":
                self.reply(200, self.server.repo.assessment(self.cid))
                return
            if self.path == "/v2/enrolled":
                self.reply(200, "\n".join(sorted(t for t,g in self.server.repo.state["games"].items() if g["enabled"])))
                return
            if self.path == "/v2/discover":
                self.reply(200,"\n".join(self.server.repo.discovery(self.cid)))
                return
            if self.path == "/v1/work":
                self.reply(200, "\n".join(self.server.repo.work(self.cid)))
                return
            parts = self.path.split("/")
            if len(parts) == 4 and parts[1:3] == ["v1", "recovery"]:
                r = self.server.repo
                check(r.state["paused"] and r.recovery_id == parts[3], "No recovery grant")
                g = r.state["games"][ZELDA]
                j = g["job"]
                if j is None:
                    j = json.loads((r.root / "jobs" / (parts[3]+".json")).read_text())
                    check(not g["enabled"] and j["status"] == "cancelled_verified_unchanged", "Recovery already closed")
                check(j["id"] == parts[3] and j["cid"] == self.cid and j["title"] == ZELDA and
                      j["status"] in ("blocked","cancelled_verified_unchanged"), "Wrong recovery job")
                self.reply(200,"ZELDA")
                return
            if len(parts) == 6 and parts[1:3] == ["v1", "job"] and parts[4] == "blob":
                _, j = self.server.repo.job(self.cid, parts[3])
                sha = parts[5]
                check(j["status"] == "claimed" and any(v["entry"]["sha256"] == sha for v in j["changes"].values()), "Blob not authorized")
                self.server.repo.verify_blob(sha, force=True)
                p = self.server.repo.blobs / sha
                self.send_response(200)
                self.send_header("Content-Length", str(p.stat().st_size))
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                with p.open("rb") as f:
                    while block := f.read(256 * 1024):
                        self.wfile.write(block)
                return
            self.reply(404)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            print("GET REJECTED", str(exc), flush=True)
            try:
                self.reply(409, "Request blocked")
            except OSError:
                pass

    def do_POST(self):
        if not self.authorized():
            return
        r = self.server.repo
        try:
            n = self.length(8 * 1024 * 1024)
            body = self.rfile.read(n)
            check(len(body) == n, "Incomplete body")
            p = self.path.split("/")
            if self.cid == "admin":
                if self.path in ("/admin/enable", "/admin/resolve", "/admin/native-add", "/admin/zelda-delete", "/admin/first-save", "/admin/first-ppr", "/admin/native-full"):
                    obj = json.loads(body)
                    if self.server.public:
                        check(r.state["paused"], "Pause sync before enrollment or conflict resolution")
                        check(obj.get("title") != ZELDA and not self.path.endswith("zelda-delete"), "Unsupported title")
                        check(self.server.experimental_native or self.path in ("/admin/enable", "/admin/resolve") and obj.get("experimental") is False, "Experimental features disabled")
                    check(set(obj) == {"title", "source", "expected", "experimental"} and type(obj["experimental"]) is bool and isinstance(obj["expected"], dict), "Explicit source and snapshot IDs required")
                    if self.path.endswith("enable"):
                        r.enable(obj["title"], obj["source"], obj["expected"], obj["experimental"])
                    elif self.path.endswith(("first-save","first-ppr")):
                        check(obj["experimental"], "Explicit experimental confirmation required")
                        r.enable_first(obj["title"], obj["source"], obj["expected"], self.path.endswith("first-ppr"))
                    elif self.path.endswith("native-full"):
                        check(obj["experimental"], "Explicit experimental confirmation required")
                        r.enable_native_full(obj["title"], obj["source"], obj["expected"])
                    elif self.path.endswith("native-add"):
                        check(obj["experimental"], "Explicit experimental confirmation required")
                        r.enable_native_add(obj["title"], obj["source"], obj["expected"])
                    elif self.path.endswith("zelda-delete"):
                        check(obj["experimental"], "Explicit experimental confirmation required")
                        r.enable_zelda_delete(obj["title"], obj["source"], obj["expected"])
                    else:
                        r.resolve(obj["title"], obj["source"], obj["expected"])
                elif self.path == "/admin/auto-first":
                    check(self.server.experimental_native, "Experimental features disabled")
                    obj=json.loads(body);check(set(obj) in ({"enabled"},{"enabled","legacy"}),"Expected policy")
                    r.set_auto_first(obj["enabled"],obj.get("legacy",False))
                elif self.path == "/admin/disable-experimental":
                    obj=json.loads(body);check(set(obj)=={"title"},"Expected title")
                    r.disable_experimental(obj["title"])
                elif self.path in ("/admin/pause", "/admin/resume"):
                    r.state["paused"] = self.path.endswith("pause")
                    r.save()
                    if not r.state["paused"]:
                        for title in list(r.state["games"]): r.try_auto_first(title)
                else:
                    raise ValueError("Unknown admin operation")
                self.reply(200, "OK")
                return
            if self.path == "/v2/heartbeat":
                status = body.decode()
                check(status in ("STARTING","PLAYING","SETTLING","CHECKING","READY","BLOCKED","PAUSED","WAIT","BACKUP","STOPPED"), "Invalid status")
                r.agents[self.cid] = {"status": status, "time": now()}
                self.reply(200, "OK")
            elif self.path == "/v1/snapshot":
                obj = json.loads(body)
                check(not self.server.public or obj.get("title") != ZELDA, "Unsupported title")
                self.reply(201, r.observe(self.cid, obj))
            elif len(p) == 5 and p[1:3] == ["v1", "claim"]:
                j = r.claim(self.cid, p[3], p[4])
                old = entries(r.load(j["title"], self.cid, j["before"]))
                tags = [x for x,v in (("FIRST",j.get("first")),("LEGACY",j.get("legacy"))) if v]
                lines = [j["id"] + ("\t"+",".join(tags) if tags else "")]
                for name, c in sorted(j["changes"].items()):
                    f = c["entry"]
                    parts = [name, str(f["bytes"]), f["sha256"], c["cid"], old.get(name,{}).get("sha256","-"), old.get(name,{}).get("meta","-"), f["meta"]]
                    if j["title"] != ZELDA and name not in old:
                        parts.append(c["row"])
                    lines.append("\t".join(parts))
                for name,c in sorted(j.get("deletes",{}).items()):
                    f=old[name]
                    lines.append("\t".join((name,str(f["bytes"]),"-",c["cid"],f["sha256"],
                                             "-" if j["title"]==ZELDA else f["meta"],"-",
                                             "DEL" if j["title"]==ZELDA else "DEL:"+c["row"])))
                self.reply(200, "\n".join(lines))
            elif len(p) == 4 and p[1:3] == ["v1", "ready"]:
                r.ready(self.cid, p[3], body.decode())
                self.reply(200, "READY")
            elif len(p) == 4 and p[1:3] == ["v1", "complete"]:
                r.complete(self.cid, p[3], json.loads(body))
                self.reply(200, "VERIFIED")
            elif len(p) == 4 and p[1:3] == ["v1", "cancel-prepare"]:
                r.cancel_prepare(self.cid,p[3],json.loads(body))
                self.reply(200,"CANCELLED")
            elif len(p) == 4 and p[1:3] == ["v1", "recover-zelda"]:
                r.recover_zelda(self.cid, p[3], json.loads(body))
                self.reply(200,"RECOVERY VERIFIED")
            elif len(p) == 4 and p[1:3] == ["v1", "fail"]:
                r.fail(self.cid, p[3])
                self.reply(200, "BLOCKED")
            else:
                self.reply(404)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            print("POST REJECTED", self.path.split("/")[2:3], str(exc), flush=True)
            self.reply(409, str(exc))

class Server(HTTPServer):
    allow_reuse_address = True
    def __init__(self, addr, root, *, public=False):
        self.public = public
        self.experimental_native = True
        if public:
            users = json.loads((Path(root) / "users.json").read_text())
            check(set(users) == {"console_a","console_b"} and all(isinstance(u,str) and re.fullmatch(r"[0-9a-f]{8}",u) and 0 < int(u,16) <= 0x7fffffff for u in users.values()) and len(set(users.values())) == 2, "Invalid profile configuration")
            policy = json.loads((Path(root) / "policy.json").read_text())
            check(set(policy) == {"experimental_native"} and type(policy["experimental_native"]) is bool, "Invalid policy")
            self.experimental_native = policy["experimental_native"]
            state_path = Path(root) / "state.json"
            if state_path.exists():
                existing = json.loads(state_path.read_text())
                check(existing.get("public_profiles") == users, "Existing store belongs to another configuration or legacy version")
                check(ZELDA not in existing["games"], "Unsupported legacy data; use a fresh public store")
                check(self.experimental_native or not existing.get("auto_first") and not any(g.get("legacy") or g.get("native_add") or g.get("native_delete") or g.get("first_target") for g in existing["games"].values()), "Experimental store requires matching policy")
            USERS.clear(); USERS.update(users)
        self.repo = Repository(root, None if public else os.environ.get("SAVEPROBE_ZELDA_RECOVERY") or None)
        if public:
            check(ZELDA not in self.repo.state["games"], "Unsupported legacy data; use a fresh public store")
            check(self.experimental_native or not self.repo.state.get("auto_first") and not any(g.get("legacy") or g.get("native_add") or g.get("native_delete") or g.get("first_target") for g in self.repo.state["games"].values()), "Experimental store requires matching policy")
            self.repo.state["public_profiles"] = users
            self.repo.state["paused"] = True
            self.repo.save()
        self.root = self.repo.root
        self.blobs = self.repo.blobs
        self.tokens = {cid: (self.root / (cid + ".token")).read_text().strip() for cid in (*USERS, "admin")}
        check(all(HEX.fullmatch(t) for t in self.tokens.values()) and len(set(self.tokens.values())) == 3, "Invalid tokens")
        super().__init__(addr, Handler)
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(15)
        return sock, addr

if __name__ == "__main__":
    print("SaveProbe 1.3.4 public preview: synchronization paused at startup", flush=True)
    Server(("0.0.0.0", 8795), "/store", public=True).serve_forever()
