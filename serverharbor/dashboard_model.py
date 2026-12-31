"""Local, declarative Pro dashboard documents. No arbitrary code or commands."""
import json
import math
import re
import uuid
from pathlib import Path
from .core import HarborError, atomic_text
from .dashboard import layout_for

MAX_CARDS = 40
MAX_BYTES = 256 * 1024
COLORS = ("background", "foreground", "accent", "border")
GLOBAL_COLORS = ("background", "surface", "foreground", "accent", "border")
SOURCES = {
    "cpu": "CPU usage", "memory": "Memory usage", "memory_used": "Memory used",
    "memory_free": "Memory available", "memory_total": "Memory total",
    "root": "Root disk usage", "disk": "Selected filesystem usage",
    "disk_used": "Selected filesystem used", "disk_free": "Selected filesystem free",
    "disk_total": "Selected filesystem capacity", "uptime": "Uptime",
    "load": "Load average", "host": "Hostname", "os": "Operating system", "kernel": "Kernel",
}
ACTIONS = {"overview":"Overview", "services":"Services", "containers":"Containers",
           "setup":"Setup", "terminal":"Terminal", "files":"Files",
           "compose":"Compose", "updates":"Updates", "history":"History", "command":"Commands"}
HISTORY = {"cpu":"CPU history", "memory":"Memory history", "disk":"Root disk history"}
KINDS = {"metric":"Metric / gauge", "note":"Text / note", "action":"Navigation button",
         "history":"History chart", "filesystems":"Filesystem list", "shortcuts":"Quick actions"}
PRESETS = {
    "System": {},
    "Midnight": dict(background="#101827",surface="#1e293b",foreground="#e2e8f0",accent="#38bdf8",border="#334155"),
    "Forest": dict(background="#10251f",surface="#1a382d",foreground="#e4f3e7",accent="#65d68a",border="#36594b"),
    "Paper": dict(background="#f1f5f9",surface="#ffffff",foreground="#172033",accent="#2563eb",border="#cbd5e1"),
    "Graphite": dict(background="#161616",surface="#252525",foreground="#f4f4f5",accent="#f59e0b",border="#424242"),
}
ID = re.compile(r"[a-zA-Z0-9_-]{1,64}\Z")
HEX = re.compile(r"#[0-9a-fA-F]{6}\Z")

def fail(message): raise HarborError(message)
def string(value,n):
    if not isinstance(value,str) or len(value)>n or "\x00" in value: fail("Invalid dashboard text.")
    return value
def choice(value,options):
    if not isinstance(value,str) or value not in options: fail("Invalid dashboard option.")
    return value
def integer(value,lo,hi):
    if type(value) is not int or not lo<=value<=hi: fail("Dashboard number out of range.")
    return value
def boolean(value):
    if type(value) is not bool: fail("Invalid dashboard toggle.")
    return value
def color(value):
    if not isinstance(value,str) or (value and not HEX.fullmatch(value)): fail("Use a #RRGGBB color or leave it blank.")
    return value.lower()
def palette(data,fields):
    if not isinstance(data,dict): fail("Invalid dashboard colors.")
    return {k:color(data.get(k,"")) for k in fields}
def card(kind="metric", source=None, identifier=None, title=None, **changes):
    source=source or ("cpu" if kind in ("metric","history") else "containers" if kind=="action" else "")
    title=title if title is not None else (SOURCES.get(source,"Metric") if kind=="metric" else HISTORY.get(source,"History") if kind=="history" else ACTIONS.get(source,"Open page") if kind=="action" else {"note":"Note","filesystems":"Filesystems","shortcuts":"Quick actions"}[kind])
    result=dict(id=identifier or uuid.uuid4().hex,kind=kind,title=title,source=source,
                note="",mount="/",hidden=False,span=4 if kind in ("filesystems","shortcuts") else 1,
                height="normal",show_title=True,show_detail=True,show_bar=True,
                text_size="normal",colors={k:"" for k in COLORS})
    result.update(changes)
    return result
def default_document():
    return dict(version=2,columns=3,gap=12,padding=16,radius=14,
        show_header=True,show_refresh=True,colors={k:"" for k in GLOBAL_COLORS},
        cards=[card("metric",k,k,title=t) for k,t in
               [("cpu","CPU"),("memory","Memory"),("root","Root disk"),("uptime","Uptime"),("load","Load average")]]
              +[card("filesystems",identifier="filesystems"),card("shortcuts",identifier="shortcuts",hidden=True)])
def validate_document(d):
    if not isinstance(d,dict) or type(d.get("version")) is not int or d["version"]!=2: fail("Unsupported dashboard layout.")
    rows=d.get("cards")
    if not isinstance(rows,list) or len(rows)>MAX_CARDS: fail("A dashboard can contain up to 40 cards.")
    cards=[]; seen=set()
    for c in rows:
        if not isinstance(c,dict): fail("Invalid dashboard card.")
        i=c.get("id")
        if not isinstance(i,str) or not ID.fullmatch(i) or i in seen: fail("Invalid or duplicate card ID.")
        seen.add(i)
        kind=choice(c.get("kind"),KINDS)
        source=choice(c.get("source"),SOURCES if kind=="metric" else HISTORY if kind=="history" else ACTIONS if kind=="action" else ("",))
        cards.append(dict(id=i,kind=kind,source=source,title=string(c.get("title"),100),
            note=string(c.get("note"),2000),mount=string(c.get("mount"),512),hidden=boolean(c.get("hidden")),
            span=integer(c.get("span"),1,4),height=choice(c.get("height"),("compact","normal","tall")),
            show_title=boolean(c.get("show_title")),show_detail=boolean(c.get("show_detail")),show_bar=boolean(c.get("show_bar")),
            text_size=choice(c.get("text_size"),("small","normal","large")),colors=palette(c.get("colors"),COLORS)))
    result=dict(version=2,columns=integer(d.get("columns"),1,4),gap=integer(d.get("gap"),0,32),
        padding=integer(d.get("padding"),4,32),radius=integer(d.get("radius"),0,32),
        show_header=boolean(d.get("show_header")),show_refresh=boolean(d.get("show_refresh")),
        colors=palette(d.get("colors"),GLOBAL_COLORS),cards=cards)
    if len((json.dumps(result,indent=2,ensure_ascii=False)+"\n").encode())>MAX_BYTES: fail("Dashboard layout is too large.")
    return result
def migrate(legacy):
    d=default_document()
    byid={c["id"]:c for c in d["cards"]}
    d["cards"]=[byid[k] for k in legacy["order"]]
    for c in d["cards"]: c["hidden"]=c["id"] in legacy["hidden"]
    d["columns"]=legacy["columns"]
    return d
def path_for(root,profile_id=None):
    root=Path(root)
    if profile_id is None: return root/"dashboard-v2.json"
    if not isinstance(profile_id,str) or not ID.fullmatch(profile_id): fail("Invalid dashboard profile.")
    return root/"dashboard-layouts"/(profile_id+".json")
def read_document(path):
    try:
        with path.open("rb") as f: raw=f.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES: return None
        return validate_document(json.loads(raw))
    except (OSError,ValueError,UnicodeError,HarborError,RecursionError): return None
def has_override(root,profile_id):
    return profile_id is not None and read_document(path_for(root,profile_id)) is not None
def dashboard_for(root,pro,profile_id=None):
    if not pro: return default_document()
    if profile_id is not None:
        d=read_document(path_for(root,profile_id))
        if d is not None: return d
    shared=read_document(path_for(root))
    return shared if shared is not None else migrate(layout_for(root,True))
def save_dashboard(root,pro,document,profile_id=None):
    if not pro: fail("Dashboard customization requires Pro.")
    d=validate_document(document)
    atomic_text(path_for(root,profile_id),json.dumps(d,indent=2,ensure_ascii=False)+"\n")
    return d
def clear_override(root,pro,profile_id):
    if not pro or profile_id is None: fail("A Pro server override is required.")
    path_for(root,profile_id).unlink(missing_ok=True)
def packed_cards(d):
    row=col=0
    for c in d["cards"]:
        if c["hidden"]: continue
        span=min(c["span"],d["columns"])
        if col+span>d["columns"]: row+=1; col=0
        yield c,col,row,span
        col+=span
        if col==d["columns"]: col=0; row+=1
def move_card(d,identifier,delta):
    rows=d["cards"]; index=next((i for i,c in enumerate(rows) if c["id"]==identifier),None)
    if index is None or not 0<=index+delta<len(rows): return False
    rows.insert(index+delta,rows.pop(index)); return True
def drop_card(d,source,target):
    rows=d["cards"]
    a=next((i for i,c in enumerate(rows) if c["id"]==source),None)
    b=next((i for i,c in enumerate(rows) if c["id"]==target),None)
    if a is None or b is None or a==b: return False
    rows.insert(b,rows.pop(a)); return True
def duplicate_card(d,identifier):
    if len(d["cards"])>=MAX_CARDS: fail("Card limit reached.")
    import copy
    for i,c in enumerate(d["cards"]):
        if c["id"]==identifier:
            new=copy.deepcopy(c); new["id"]=uuid.uuid4().hex; new["title"]=(c["title"]+" copy")[:100]
            d["cards"].insert(i+1,new); return new
    fail("Card not found.")
def gib(k): return f"{k/1024**2:.1f} GiB"
def metric(c,s):
    if s is None: return "—","Waiting for server data",None
    k=c["source"]
    if k=="cpu": return f"{s.cpu:.1f}%","Active time",s.cpu/100
    if k=="memory": return f"{s.memory:.1f}%",f"{gib(s.memory_used_kib)} / {gib(s.memory_total_kib)}",s.memory/100
    if k=="memory_used": return gib(s.memory_used_kib),"Memory used",s.memory/100
    if k=="memory_free": return gib(max(0,s.memory_total_kib-s.memory_used_kib)),"Memory available",1-s.memory/100
    if k=="memory_total": return gib(s.memory_total_kib),"Total memory",None
    if k=="uptime":
        mins=int(s.uptime//60); days,mins=divmod(mins,1440); hours,mins=divmod(mins,60)
        return (f"{days}d " if days else "")+f"{hours}h {mins}m","Since system boot",None
    if k=="load": return s.load,"1 / 5 / 15 minutes",None
    if k in ("host","os","kernel"): return getattr(s,k),SOURCES[k],None
    mount="/" if k=="root" else c["mount"]
    disk=next((x for x in s.disks if x.mount==mount),None)
    if disk is None: return "Unavailable",f"Filesystem {mount} not found",None
    if k=="disk_used": return gib(disk.used_kib),f"{mount} • used",disk.percent/100
    if k=="disk_free": return gib(disk.available_kib),f"{mount} • free",disk.available_kib/disk.total_kib if disk.total_kib else None
    if k=="disk_total": return gib(disk.total_kib),f"{mount} • capacity",None
    return f"{disk.percent}%",f"{mount} • {gib(disk.available_kib)} free",disk.percent/100
def history_points(rows,source,limit=24):
    points=[]
    for r in rows[-limit:]:
        v=r.get(source) if isinstance(r,dict) else None
        if type(v) in (int,float) and math.isfinite(v) and 0<=v<=100: points.append(float(v))
    return points
def contrast(bg):
    # WCAG relative luminance, choose the higher contrast of white/black.
    rgb=[int(bg[i:i+2],16)/255 for i in (1,3,5)]
    y=sum(w*(x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4) for x,w in zip(rgb,(.2126,.7152,.0722)))
    return "#000000" if y>.179 else "#ffffff"
def dashboard_css(d,scope):
    d=validate_document(d)
    if not ID.fullmatch(scope): fail("Invalid style scope.")
    base="."+scope; g=d["colors"]; rules=[]
    def add(sel,styles):
        if styles: rules.append(sel+" { "+"; ".join(styles)+"; }")
    def props(**kwargs): return [k.replace("_","-")+": "+v for k,v in kwargs.items() if v]
    add(base,props(background_color=g["background"],color=g["foreground"] or (contrast(g["background"]) if g["background"] else "")))
    for c in d["cards"]:
        p=base+" .sh-card-"+c["id"]; cc=c["colors"]; bg=cc["background"] or g["surface"]
        fg=cc["foreground"] or (contrast(cc["background"]) if cc["background"] else g["foreground"] or (contrast(bg) if bg else ""))
        accent=cc["accent"] or g["accent"]
        add(p,props(background_color=bg or "@card_bg_color",color=fg,
            border_color=cc["border"] or g["border"] or "alpha(@window_fg_color, .14)",border_style="solid",
            border_width="1px",border_radius=str(d["radius"])+"px",padding=str(d["padding"])+"px"))
        add(p+" label",props(color=fg))
        add(p+" .sh-value",props(font_size={"small":"20px","normal":"27px","large":"36px"}[c["text_size"]],font_weight="700"))
        add(p+" progressbar progress",props(background_color=accent))
        add(p+" .sh-history-bar",props(background_color=accent or "@accent_bg_color",border_radius="3px"))
    return "\n".join(rules)
