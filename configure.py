#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Create private local settings and console-specific build headers."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile

CIDS = ("console_a", "console_b")
def validate(ip, profiles):
    addr = ipaddress.IPv4Address(ip)
    if not any(addr in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("Use a private LAN IPv4 address")
    if set(profiles) != set(CIDS):
        raise ValueError("Two console profiles required")
    result = {}
    for c in CIDS:
        u = profiles[c]["uid"].lower().removeprefix("0x")
        a = profiles[c]["aid"].lower().removeprefix("0x")
        if not re.fullmatch(r"[0-9a-f]{8}", u) or not 0 < int(u, 16) <= 0x7fffffff:
            raise ValueError("UID: eight hex digits, positive signed 32-bit")
        if not re.fullmatch(r"[0-9a-f]{16}", a) or not int(a, 16):
            raise ValueError("Account ID: sixteen hex digits, nonzero")
        result[c] = {"uid":u,"aid":a}
    if result[CIDS[0]]["uid"] == result[CIDS[1]]["uid"]:
        raise ValueError("This preview requires separate local user IDs")
    return str(addr), result

def create(dest, ip, profiles, experimental=False):
    ip, profiles = validate(ip, profiles)
    dest = Path(dest)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("Private configuration already exists; refusing overwrite")
    old_umask = os.umask(0o077)
    temp = None
    try:
        temp = Path(tempfile.mkdtemp(prefix=".configure-", dir=dest.parent))
        store = temp / "store"; store.mkdir()
        (temp / "config.json").write_text(json.dumps({"nas_ip":ip, "profiles":profiles, "experimental_native":experimental}, indent=2))
        (store / "users.json").write_text(json.dumps({c:profiles[c]["uid"] for c in CIDS}))
        (store / "policy.json").write_text(json.dumps({"experimental_native":experimental}))
        for c in (*CIDS, "admin"):
            token = secrets.token_hex(32)
            (store / (c+".token")).write_text(token+"\n")
            if c == "admin":
                continue
            peer = next(x for x in CIDS if x != c)
            u, a = profiles[c]["uid"], profiles[c]["aid"]
            d = temp / "generated" / c; d.mkdir(parents=True)
            (d / "config-v10.h").write_text(f'''#define PROBE_TOKEN "{token}"
#define PROBE_CONSOLE "{c}"
#define PROBE_EXPECTED_UID 0x{u}
#define PROBE_EXPECTED_AID UINT64_C(0x{a})
#define PROBE_PEER_CONSOLE "{peer}"
#define PROBE_PEER_UID 0x{profiles[peer]["uid"]}
#define PROBE_PEER_AID UINT64_C(0x{profiles[peer]["aid"]})
#define PROBE_NAS_IP "{ip}"
#define PROBE_DB "/system_data/savedata_prospero/{u}/db/user/savedata.db"
#define PROBE_EXPERIMENTAL_NATIVE {int(experimental)}
''')
        if dest.exists():
            raise FileExistsError("Configuration already exists")
        temp.rename(dest)
        temp=None
    finally:
        if temp is not None:
            shutil.rmtree(temp)
        os.umask(old_umask)

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experimental-native",action="store_true",help="Allow experimental features, still requiring separate enrollment")
    args=parser.parse_args()
    try:
        ip=input("NAS private LAN IPv4: ").strip()
        profiles={c:{"uid":input(c+" local UID (8 hex digits): ").strip(), "aid":input(c+" account ID (16 hex digits): ").strip()} for c in CIDS}
        create(Path(__file__).resolve().parent/"private",ip,profiles,args.experimental_native)
    except (ValueError,OSError) as exc:
        parser.exit(1,f"Setup failed: {exc}\n")
    print("Private configuration created. Never share private/ or the generated ELFs.")
