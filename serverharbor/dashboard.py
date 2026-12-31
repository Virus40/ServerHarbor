"""Validated, local dashboard layout settings. Free always gets defaults."""
import json
from pathlib import Path
from .core import HarborError, atomic_text

CARDS={"cpu":"CPU","memory":"Memory","root":"Root disk","uptime":"Uptime","load":"Load average","filesystems":"Filesystems","shortcuts":"Quick actions"}
DEFAULT=("cpu","memory","root","uptime","load","filesystems")
def validate_layout(data):
    if not isinstance(data,dict): raise HarborError("Invalid dashboard layout.")
    order=data.get("order"); hidden=data.get("hidden"); columns=data.get("columns")
    if not isinstance(order,list) or len(order)!=len(CARDS) or any(not isinstance(x,str) for x in order) or set(order)!=set(CARDS): raise HarborError("Invalid dashboard card order.")
    if not isinstance(hidden,list) or any(not isinstance(x,str) or x not in CARDS for x in hidden) or len(set(hidden))!=len(hidden) or len(hidden)>=len(CARDS): raise HarborError("Keep at least one visible dashboard card.")
    if type(columns) is not int or columns not in (1,2,3): raise HarborError("Choose one, two or three columns.")
    return {"order":list(order),"hidden":list(hidden),"columns":columns}
def default_layout():
    return {"order":list(CARDS),"hidden":["shortcuts"],"columns":3}
def layout_for(root,pro):
    if not pro: return default_layout()
    try: return validate_layout(json.loads((Path(root)/"dashboard.json").read_text()))
    except (OSError,ValueError,HarborError): return default_layout()
def save_layout(root,pro,data):
    if not pro: raise HarborError("Dashboard customization requires Pro.")
    data=validate_layout(data)
    atomic_text(Path(root)/"dashboard.json",json.dumps(data,indent=2)+"\n")
    return data
def visible_cards(layout): return [x for x in layout["order"] if x not in layout["hidden"]]

def profile_allowed(pro,profiles,profile):
    if profile is None: return False
    return bool(pro or any(p.id==profile.id for p in profiles[:2]))
