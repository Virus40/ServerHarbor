#!/usr/bin/env python3
"""Preserve the public billing configuration of the currently installed Flatpak."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from serverharbor import APP_ID, LEGACY_APP_ID
from serverharbor.core import atomic_text
from serverharbor.polar_billing import CONFIG_PATH,validate_config

def import_configuration(mode, path=CONFIG_PATH, run=subprocess.run, source_id=APP_ID):
    if source_id not in (APP_ID,LEGACY_APP_ID): raise ValueError("Unsupported source application.")
    result=run(["flatpak","run","--command=cat",source_id,"/app/lib/serverharbor/serverharbor/billing_config.json"],
               capture_output=True,text=True,timeout=20,check=True)
    raw=json.loads(result.stdout)
    config=validate_config(raw)
    if not config["enabled"] or config["mode"]!=mode:
        raise ValueError("Installed billing environment does not match the requested environment.")
    # Copy only allowlisted public configuration, not stored license or secrets.
    public={k:config[k] for k in ("provider","mode","organization_id","benefit_id","slug","checkout_links","allow_preview")}
    atomic_text(Path(path),json.dumps(public,indent=2)+"\n")
    return mode

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode",required=True,choices=("sandbox","live"))
    p.add_argument("--from-legacy",action="store_true",help="Read the old private RC1 installation instead of the new app.")
    args=p.parse_args()
    try:
        import_configuration(args.mode,source_id=LEGACY_APP_ID if args.from_legacy else APP_ID)
    except (OSError,ValueError,subprocess.SubprocessError):
        p.error("Could not import the requested public billing configuration from the installed Flatpak. Current source configuration was not changed.")
    print("Preserved installed "+args.mode+" public billing configuration. No saved license key was read or copied.")

if __name__=="__main__": main()
