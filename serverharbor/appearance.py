"""Validated local appearance preferences; no credentials or machine data."""
import json
import re
from pathlib import Path
from .core import atomic_text

DEFAULTS={"theme":"system","accent":"","opacity":96,"density":"comfortable","sidebar":225}
GROUPS={
    "Dashboard":("overview","history"),
    "Manage":("services","containers","compose","updates","migration"),
    "Tools":("terminal","files","command","setup"),
    "Recovery":("recovery","guard","time_machine","assistant"),
}
PAGE_GROUP={page:group for group,pages in GROUPS.items() for page in pages}

def normalize(value):
    value=value if isinstance(value,dict) else {}
    result=DEFAULTS.copy()
    for name,choices in (("theme",("system","light","dark")),("density",("comfortable","compact"))):
        if value.get(name) in choices: result[name]=value[name]
    color=value.get("accent")
    if isinstance(color,str) and re.fullmatch(r"#[0-9a-fA-F]{6}",color): result["accent"]=color.lower()
    for name,lo,hi in (("opacity",88,100),("sidebar",205,300)):
        number=value.get(name)
        if type(number) is int: result[name]=max(lo,min(hi,number))
    return result

def load_appearance(root):
    try:
        with (Path(root)/"appearance.json").open() as f: return normalize(json.load(f))
    except (OSError,ValueError,UnicodeError): return DEFAULTS.copy()

def save_appearance(root,value):
    normalized=normalize(value)
    atomic_text(Path(root)/"appearance.json",json.dumps(normalized,indent=2)+"\n")
    return normalized

def foreground(hexcolor):
    rgb=[int(hexcolor[i:i+2],16)/255 for i in (1,3,5)]
    r,g,b=[v/12.92 if v<=.04045 else ((v+.055)/1.055)**2.4 for v in rgb]
    return "#000000" if .2126*r+.7152*g+.0722*b>.179 else "#ffffff"

def appearance_css(value):
    v=normalize(value)
    opacity=v["opacity"]/100
    pad=16 if v["density"]=="comfortable" else 10
    page=22 if v["density"]=="comfortable" else 14
    accent=v["accent"] or "@accent_bg_color"
    fg=foreground(v["accent"]) if v["accent"] else "@accent_fg_color"
    # Alpha on backgrounds alone: text, controls and charts remain opaque.
    return f"""
window.sh-main {{ background-color: alpha(@window_bg_color,{opacity:.2f}); }}
.sh-main .sidebar {{ background-color: alpha(@window_fg_color,.035); padding: {pad}px 12px; }}
.sh-main .page {{ padding: {page}px; }}
.sh-main .card {{ padding: {pad}px; }}
.sh-main headerbar {{ background-color: alpha(@headerbar_bg_color,{opacity:.2f}); }}
.sh-main .sh-nav-primary {{ padding: 5px {page}px 2px; }}
.sh-main .sh-nav-secondary {{ padding: 2px {page}px 9px; }}
.sh-main .sh-nav-primary button {{ border-radius: 10px; font-weight: 650; padding: 8px 10px; }}
.sh-main .sh-nav-secondary button {{ border-radius: 8px; padding: 5px 8px; }}
.sh-main .sh-nav-primary button:checked, .sh-main button.suggested-action {{
    background-color: {accent}; color: {fg};
}}
.sh-main .sh-nav-secondary button:checked {{ background-color: alpha({accent},.20); }}
.sh-main .server-list row:selected {{ background-color: alpha({accent},.20); color: @window_fg_color; }}
"""
