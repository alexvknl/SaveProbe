#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read only account and local user IDs from a user's decrypted param.sfo."""
import argparse
from pathlib import Path
import struct
def parse(b):
    if len(b)<20 or b[:4]!=b"\x00PSF":
        raise ValueError("Not a decrypted SFO")
    _, keys, data, count=struct.unpack_from("<IIII",b,4)
    if count>4096 or not 20+16*count<=keys<=data<=len(b):
        raise ValueError("Invalid SFO layout")
    values={}
    for i in range(count):
        k,fmt,n,cap,o=struct.unpack_from("<HHIII",b,20+16*i)
        if keys+k>=data or n>cap or o+cap>len(b)-data:
            raise ValueError("Invalid SFO entry")
        end=b.find(b"\0",keys+k,data)
        if end<0: raise ValueError("Invalid SFO key")
        name=b[keys+k:end].decode("ascii")
        if name in values: raise ValueError("Duplicate SFO key")
        values[name]=b[data+o:data+o+n]
    a=values.get("ACCOUNT_ID",b"");u=values.get("USER_ID",values.get("PARAMS",b"")[4:8])
    if len(a)<8 or len(u)<4: raise ValueError("Required identity fields unavailable")
    return f"{int.from_bytes(u[:4],'little'):08x}", f"{int.from_bytes(a[:8],'little'):016x}"
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("sfo",type=Path);args=p.parse_args()
    try: uid,aid=parse(args.sfo.read_bytes())
    except (OSError,ValueError) as e: p.exit(1,f"Error: {e}\n")
    print(f"UID: {uid}\nAccount ID: {aid}\nDo not publish these values.")
