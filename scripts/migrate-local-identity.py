#!/usr/bin/env python3
"""Optional one-time local profile/appearance migration from private RC1 to RC2.

Run on the Linux desktop outside Flatpak, with both apps closed.
No network, vault access, license transfer, remote operations or trust copying.
"""
from __future__ import annotations
import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from serverharbor import APP_ID, LEGACY_APP_ID
from serverharbor.core import HarborError, Server, Store
from serverharbor.appearance import normalize, save_appearance

MAX_FILE = 2 * 1024 * 1024

def paths(home):
    base=Path(home)/".var/app"
    return tuple(base/id/"data/serverharbor" for id in (LEGACY_APP_ID, APP_ID))

def read_json(path, *, optional=False):
    # Do not follow file symlinks or open unlimited/device data.
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        if optional: return None
        raise
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_FILE:
            raise HarborError("Invalid migration source file.")
        data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE: raise HarborError("Migration source file is too large.")
    return json.loads(data)

def preview(source,destination):
    source,destination=Path(source),Path(destination)
    if source.is_symlink() or not source.is_dir():
        raise HarborError("The old local profile directory is missing or linked.")
    if os.path.lexists(destination):
        raise HarborError("New app data already exists. Nothing will be overwritten; use manual profile entry or keep the existing data.")
    if source.resolve()==destination.resolve():
        raise HarborError("Source and destination must be distinct.")
    rows=read_json(source/"servers.json",optional=True)
    if rows is None: rows=[]
    if not isinstance(rows,list): raise HarborError("Invalid source profiles.")
    result=[]
    for row in rows:
        if not isinstance(row,dict) or set(row)-{"id","name","host","user","port","auto_connect"}:
            raise HarborError("Unexpected profile fields; nothing was imported.")
        if not isinstance(row.get("id"),str) or not re.fullmatch(r"[0-9a-f]{32}",row["id"]):
            raise HarborError("Invalid source profile identifier.")
        if not all(isinstance(row.get(k),str) for k in ("name","host","user")):
            raise HarborError("Invalid source profile fields.")
        if "auto_connect" in row and type(row["auto_connect"]) is not bool:
            raise HarborError("Invalid source connection preference.")
        clean=Server.new(row["name"],row["host"],row["user"],row.get("port"))
        # Preserve the endpoint, but force manual verification and sign-in.
        result.append(Server(row["id"],clean.name,clean.host,clean.user,clean.port,False))
    if len({p.id for p in result})!=len(result):
        raise HarborError("Duplicate source profile identifiers.")
    raw=read_json(source/"appearance.json",optional=True)
    if raw is not None and not isinstance(raw,dict): raise HarborError("Invalid source appearance preferences.")
    appearance=normalize(raw) if raw is not None else None
    return result,appearance

def migrate(source,destination,*,apply=False):
    destination=Path(destination)
    profiles,appearance=preview(source,destination)
    if not apply: return len(profiles),appearance is not None
    destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    stage=Path(tempfile.mkdtemp(prefix=".serverharbor-import-",dir=destination.parent))
    try:
        store=Store(stage)
        store.save(profiles)
        if appearance is not None: save_appearance(stage,appearance)
        # Recheck before publishing a complete staged store. A nonempty
        # concurrently created destination cannot be replaced by rename.
        if os.path.lexists(destination):
            raise HarborError("New app data appeared. Nothing was overwritten.")
        os.rename(stage,destination)
    finally:
        if stage.exists(): shutil.rmtree(stage)
    return len(profiles),appearance is not None

def check_apps_closed(run=subprocess.run):
    result=run(["flatpak","ps","--columns=application"],capture_output=True,text=True,check=True,timeout=10)
    active=set(result.stdout.split())
    if APP_ID in active or LEGACY_APP_ID in active:
        raise HarborError("Close both ServerHarbor installations before applying the migration.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply",action="store_true",help="Explicitly copy validated profiles and appearance into an absent destination.")
    args=p.parse_args()
    try:
        if args.apply: check_apps_closed()
        n,appearance=migrate(*paths(Path.home()),apply=args.apply)
    except (HarborError,OSError,ValueError,TypeError,subprocess.SubprocessError):
        # Do not print profile names, endpoints, secret-like values or paths.
        print("Migration blocked: check that both apps are closed, old profile data is valid, and the new store does not exist. No existing user data is overwritten.",file=sys.stderr)
        return 1
    print(f"{'Migrated' if args.apply else 'Preview'}: {n} profile(s); appearance {'included' if appearance else 'not present'}.")
    print("Auto-connect is disabled for imported profiles. No passwords, SSH pins, license keys, histories or custom dashboard notes are copied.")
    print("Verify host keys again and sign in manually. Restore Pro with your existing customer license in the matching Polar environment.")
    if not args.apply: print("No changes made. Run again with --apply before launching the new app to confirm.")
    return 0

if __name__=="__main__": sys.exit(main())
