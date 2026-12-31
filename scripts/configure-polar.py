#!/usr/bin/env python3
"""Set up desktop checkout with public Polar details only; no access token."""
import argparse
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from serverharbor.polar_billing import CONFIG_PATH, validate_config
from serverharbor.core import atomic_text

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--mode",choices=("sandbox","live"))
p.add_argument("--organization-id")
p.add_argument("--benefit-id")
p.add_argument("--slug")
p.add_argument("--monthly")
p.add_argument("--annual")
p.add_argument("--lifetime")
a=p.parse_args()
def value(v,prompt): return v if v is not None else input(prompt).strip()
try:
    print("Use public IDs and permanent checkout links. Do NOT enter API tokens or customer license keys.")
    raw={"provider":"polar","mode":value(a.mode,"Environment (sandbox/live): "),
         "organization_id":value(a.organization_id,"Organization UUID: "),
         "benefit_id":value(a.benefit_id,"Shared Pro license-key benefit UUID: "),
         "slug":value(a.slug,"Organization slug: "),
         "checkout_links":{k:value(getattr(a,k),k.title()+" checkout link: ") for k in ("monthly","annual","lifetime")}}
    cfg=validate_config(raw)
    if not cfg["enabled"]: raise ValueError("Choose sandbox or live.")
    raw["allow_preview"]=False
    atomic_text(CONFIG_PATH,json.dumps(raw,indent=2)+"\n")
except (ValueError,EOFError,KeyboardInterrupt) as e:
    p.error(str(e) or "Configuration canceled.")
print("Polar "+raw["mode"]+" configured. Rebuild the app. Pro preview is disabled.")
