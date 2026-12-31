# SPDX-License-Identifier: GPL-3.0-or-later
import json
import sys
import urllib.request
from pathlib import Path

args = sys.argv[1:]
if not args or args not in (["status"],["pause"],["resume"]) and not (len(args)==3 and args[0]=="enable"):
    raise SystemExit("Usage: control-v09.py status | pause | resume | enable PPSAxxxxx console_a|console_b")
token = Path("/store/admin.token").read_text().strip()
op=args[0]
headers={"Authorization":"Bearer "+token}
base="http://127.0.0.1:8795/admin/"
body=None if op=="status" else b"{}"
if op=="enable":
    req0=urllib.request.Request(base+"status",headers=headers)
    with urllib.request.urlopen(req0,timeout=60) as f:
        g=json.load(f)["games"][args[1]]
    body=json.dumps({"title":args[1],"source":args[2],
                     "expected":{c:d["id"] for c,d in g["observed"].items()},
                     "experimental":False}).encode()
req=urllib.request.Request(base+op,data=body,headers=headers)
try:
    with urllib.request.urlopen(req,timeout=60) as f:
        data=f.read().decode()
except urllib.error.HTTPError as e:
    raise SystemExit(e.read().decode().strip())
if op=="status":
    state=json.loads(data)
    print("GLOBAL PAUSE:",state["paused"])
    for title,g in sorted(state["games"].items()):
        print(title,"SYNC" if g["enabled"] else "BACKUP ONLY","latest:",g["latest"],"BLOCKED:",g["blocked"] or "-")
        for cid,o in sorted(g["observed"].items()):
            print(" ",cid,"files:",o["count"],"revision:",g["applied"].get(cid,{}).get("rev","-"),"last observed:",o["time"])
        if g["job"]: print("  JOB:",g["job"]["status"],g["job"]["cid"],g["job"]["id"])
else: print(data.strip())
