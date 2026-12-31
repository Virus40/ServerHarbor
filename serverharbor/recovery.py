"""Local, deterministic incident analysis and explicit bounded recovery actions.

No LLM, cloud service, autonomous repair, sudo policy changes or arbitrary shell.
The advisor correlates observations; it never asserts a root cause from timing.
"""
import hashlib
import json
import re
import time
import uuid
from pathlib import Path
from .core import HarborError, atomic_text, SERVICES_COMMAND, METRIC_COMMAND, service_command, docker_command
from .harborguard import BASIC, ADVANCED, DOCKER_PROBE, coverage, section

MAX_AGE=180
LOOKBACK=86400
MAX_CASES=80
JOURNAL_LIMIT=60
JOURNAL_SIZE=512*1024
STATUSES={"prepared","blocked","action dispatched","verified healthy","needs review","outcome unknown","command failed","review acknowledged"}
# System/network/storage/security dependencies must be reviewed through manual tools.
PROTECTED=re.compile(r"^(?:ssh|sshd|systemd|network|NetworkManager|docker|containerd|dbus|polkit|firewalld|ufw|nftables|iptables|fail2ban|cryptsetup|lvm|mdadm|multipath|nfs|rpcbind|apparmor|auditd|kubelet)(?:[.@_-]|$)",re.I)

def fresh(s,now):
    return isinstance(s.get("time"),int) and 0<=now-s["time"]<=MAX_AGE

def healthy(kind,state):
    if kind=="services": return len(state)==3 and state[0]=="loaded" and state[1]=="active"
    if kind=="docker": return len(state)==4 and state[2]=="running" and state[3] in ("running","healthy")
    return False

def _action(kind,name,state,scope):
    # No elevation or changes to protected system services. All other
    # suggested actions still require explicit confirmation and fresh preflight.
    if scope!="normal": return None
    try:
        if kind=="services" and len(state)==3 and state[0]=="loaded" and state[1]=="failed" and not PROTECTED.match(name):
            return service_command("start",name)
        if kind=="docker" and len(state)==4 and not PROTECTED.match(name):
            if state[2]=="exited" and state[3].startswith("failed exit "):
                return docker_command("start",state[0])
            if state[2]=="running" and state[3]=="unhealthy":
                return docker_command("restart",state[0])
    except HarborError: pass
    return None

def case_id(kind,name,state):
    return hashlib.sha256(json.dumps([kind,name,state],ensure_ascii=True,separators=(",",":")).encode()).hexdigest()[:24]

def _related(events,kind,name,now):
    # Exact target prefix, not substring or guessed dependencies.
    prefixes=(name+": ",name+" added: ",name+" no longer observed: ")
    return [e for e in reversed(events) if e.get("kind")==kind and isinstance(e.get("time"),int)
            and 0<=now-e["time"]<=LOOKBACK and isinstance(e.get("text"),str)
            and e["text"].startswith(prefixes)][:4]

def analyze(report,events=(),drift=None,*,now=None):
    now=int(time.time() if now is None else now)
    drift=drift or {}
    cases=[]
    def add(kind,name,state,level,evidence,steps,scope="normal",suggest_action=False):
        state=list(state)
        cases.append({"id":case_id(kind,name,state),"kind":kind,"name":name,"state":state,
            "level":level,"evidence":evidence,"steps":steps,
            "related":_related(events,kind,name,now),"command":_action(kind,name,state,scope) if suggest_action else None,
            "scope":scope})
    valid={k:v for k,v in report.items() if k in BASIC+ADVANCED and fresh(v,now)}
    metrics=valid.get("metrics",{})
    if metrics.get("status") in ("ok","partial"):
        data=metrics["data"]
        for mount,pct in sorted(data["disks"].items()):
            if pct>=85:
                add("metrics",mount,[str(pct)],"critical" if pct>=95 else "warning",f"Filesystem reports {pct}% used.",
                    ["Review filesystem sizes and recent growth.","Verify backups first; remove only data you recognize.","Rescan after freeing space."])
        for key in ("cpu","memory"):
            if data[key]>=90:
                add("metrics",key,[str(data[key])],"warning",f"{key.capitalize()} is {data[key]:.1f}% at scan time.",
                    ["Inspect process activity in the terminal.","Check whether load persists; one observation is not a trend.","Investigate before stopping applications."])
    critical_storage=any(c["kind"]=="metrics" and c["level"]=="critical" for c in cases)
    for kind in ("services","docker"):
        s=valid.get(kind,{})
        if s.get("status")!="ok": continue
        for name,state in sorted(s["data"].items()):
            if kind=="services" and len(state)==3 and state[1]=="failed":
                add(kind,name,state,"critical","Systemd: "+" / ".join(state),
                    ["Inspect service status and logs.","Review the exact service's recent changes and dependencies.",
                     "If safe, start only this service and verify its observed status."],s["scope"],True)
            elif kind=="docker" and len(state)==4 and (state[3] in ("unhealthy","restarting","dead") or state[3].startswith("failed exit ")):
                add(kind,name,state,"critical" if state[3] in ("unhealthy","dead") else "warning",
                    f"Docker: {state[2]} / {state[3]} • image {state[1]} • ID {state[0][:12]}",
                    ["Inspect container logs and health checks.","Review Compose configuration, mounts and dependencies.",
                     "If safe, recover only this exact container ID; verify health before declaring success."],s["scope"],True)
    for path,status in sorted(drift.items()):
        if status in ("Content changed","Permissions or ownership changed"):
            add("config",path,[status],"warning",status+" since latest captured recovery point.",
                ["Open Time Machine and compare the tracked file with the saved version.",
                 "A change may be intentional; review the diff and dependencies.",
                 "Restore only after reviewing the one-file rollback and its backup."])
    if critical_storage or metrics.get("status")!="ok":
        for c in cases:
            if c["kind"] in ("services","docker"):
                c["command"]=None
                c["steps"].insert(0,"Critical filesystem pressure was also observed. Resolve storage first; this is not proof of the failure's cause." if critical_storage else "Filesystem coverage is incomplete. Obtain a complete scan before a guided action.")
    cases.sort(key=lambda c:(c["level"]!="critical",c["kind"]!="metrics",c["kind"],c["name"]))
    completed,total=coverage(valid,True)
    missing=[k for k in BASIC+ADVANCED if valid.get(k,{}).get("status")!="ok"]
    return {"time":now,"cases":cases[:MAX_CASES],"total_cases":len(cases),"coverage":completed,"checks":total,
            "missing":missing,"drift_checked":len(drift),"drift_unavailable":sum(v not in ("Content changed","Permissions or ownership changed","Matches latest saved contents") for v in drift.values()),
            "critical_storage":critical_storage}

def journal_path(root,profile_id):
    if not re.fullmatch(r"[0-9a-f]{32}",profile_id): raise HarborError("Invalid recovery profile.")
    return Path(root)/"intelligent-recovery"/(profile_id+".json")

def load_journal(root,profile_id,scope):
    path=journal_path(root,profile_id)
    if not re.fullmatch(r"[0-9a-f]{64}",scope): raise HarborError("Invalid recovery scope.")
    if not path.exists(): return {"version":1,"scope":scope,"runs":[]}
    try:
        if path.stat().st_size>JOURNAL_SIZE: raise ValueError()
        doc=json.loads(path.read_text())
        if doc["version"]!=1 or doc["scope"]!=scope or not isinstance(doc["runs"],list) or len(doc["runs"])>JOURNAL_LIMIT: raise ValueError()
        for row in doc["runs"]:
            if not re.fullmatch(r"[0-9a-f]{32}",row["id"]) or row["status"] not in STATUSES or row["kind"] not in ("services","docker") or type(row["time"]) is not int or not 0<=row["time"]<=4102444800: raise ValueError()
            for k in ("name","detail"):
                if not isinstance(row[k],str) or len(row[k])>1000 or any(not c.isprintable() for c in row[k]): raise ValueError()
        return doc
    except (OSError,ValueError,TypeError,KeyError) as exc:
        raise HarborError("Recovery journal is unavailable or belongs to a different server. Original file preserved.") from exc

def _save_journal(root,profile_id,doc):
    encoded=json.dumps(doc,ensure_ascii=True,separators=(",",":"))+"\n"
    if len(encoded.encode())>JOURNAL_SIZE: raise HarborError("Recovery journal is full.")
    path=journal_path(root,profile_id)
    atomic_text(path,encoded)
    # Commit the dispatch intent before a remote action.
    import os
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def _inventory(kind,runner):
    cmd=SERVICES_COMMAND+" --full" if kind=="services" else DOCKER_PROBE
    result=runner(cmd,None,20,False)
    return section(kind,result[0],result[1])

def execute(root,profile_id,scope,case,analysis_time,runner,pro_check,*,now=None):
    """Exactly one reviewed action, only if the same live state is re-observed.

    No automatic retries or rollback. Remote exit or transport loss may leave
    uncertain state. Journal records dispatch before launching the command.
    """
    now=int(time.time() if now is None else now)
    if not pro_check() or not 0<=now-analysis_time<=MAX_AGE:
        raise HarborError("Recovery plan expired or Pro is inactive. Analyze again.")
    kind,name,state=case["kind"],case["name"],case["state"]
    if kind not in ("services","docker") or case["id"]!=case_id(kind,name,state):
        raise HarborError("Invalid recovery target.")
    cmd=_action(kind,name,state,case["scope"])
    if not cmd or cmd!=case["command"]: raise HarborError("This target requires manual review.")
    doc=load_journal(root,profile_id,scope)
    if len(doc["runs"])>=JOURNAL_LIMIT: raise HarborError("Recovery journal is full. Export or clear it before another action.")
    if any(r["status"] in ("prepared","action dispatched","outcome unknown") for r in doc["runs"]):
        raise HarborError("An earlier action has an uncertain outcome. Review the server and acknowledge the journal before a new action.")
    row={"id":uuid.uuid4().hex,"time":now,"kind":kind,"name":name,"status":"prepared","detail":"Waiting for read-only preflight."}
    doc["runs"].append(row); _save_journal(root,profile_id,doc)
    def finish(status,detail):
        row["status"]=status; row["detail"]=detail
        _save_journal(root,profile_id,doc)
        return dict(row)
    try:
        metrics_result=runner(METRIC_COMMAND,None,20,False)
        metrics=section("metrics",metrics_result[0],metrics_result[1])
        if metrics["status"]!="ok" or any(pct>=95 for pct in metrics["data"]["disks"].values()):
            return finish("blocked","Filesystem coverage is incomplete or critical space pressure is present. No recovery command sent.")
        current=_inventory(kind,runner)
    except Exception:
        return finish("blocked","Preflight did not complete. No recovery command sent.")
    if current["status"]!="ok" or current["data"].get(name)!=state:
        return finish("blocked","Live inventory changed or was incomplete. No recovery command sent; analyze again.")
    if not pro_check():
        return finish("blocked","Pro or the app session is no longer active. No recovery command sent.")
    finish("action dispatched","One recovery command is about to be sent. Do not retry automatically.")
    if not pro_check():
        return finish("blocked","Pro or the app session ended before dispatch. No recovery command sent.")
    try:
        result=runner(cmd,None,45,False)
    except Exception:
        return finish("outcome unknown","SSH did not return a definitive result. Inspect current state before attempting another action.")
    if result[0]!=0:
        return finish("command failed",f"Remote command exited {result[0]}. Inspect current state and logs; no automatic retry.")
    try:
        post=_inventory(kind,runner)
        observed=post["data"].get(name) if post["status"]=="ok" else None
    except Exception:
        observed=None
    if observed and (kind!="docker" or observed[0]==state[0]) and healthy(kind,observed):
        return finish("verified healthy","The command returned success and the follow-up inventory reports this target healthy at check time.")
    return finish("needs review","The command returned success but health was not confirmed. Inspect logs and rescan; no automatic retries.")


def acknowledge_uncertain(root,profile_id,scope,*,pro):
    if not pro: raise HarborError("Pro required.")
    doc=load_journal(root,profile_id,scope)
    for row in doc["runs"]:
        if row["status"] in ("prepared","action dispatched","outcome unknown"):
            row["status"]="review acknowledged"
            row["detail"]+=" User acknowledged manual server review; recovery was not verified."
    _save_journal(root,profile_id,doc)
