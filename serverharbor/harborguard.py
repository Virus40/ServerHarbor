"""HarborGuard read-only probes, findings, and bounded local observation history.

No remediation commands are executed here. Probe payloads are allowlisted
inventory fields, not logs, Docker labels/env, file contents or credentials.
"""
import base64
import binascii
import json
import re
import shlex
import time
from pathlib import Path

from .core import HarborError, METRIC_COMMAND, SERVICES_COMMAND, atomic_text, parse_metrics, parse_docker, parse_services

BASIC = ("metrics", "services", "docker")
ADVANCED = ("listeners", "packages")
NAMES = {"metrics": "CPU, RAM & filesystems", "services": "Systemd services", "docker": "Docker containers",
         "listeners": "Listening sockets", "packages": "Installed packages"}
MAX_ROWS = 12000
MAX_EVENTS = 300
MAX_FILE = 8 * 1024 * 1024
# Explicit projection: docker ps's default JSON object also includes command
# lines and labels, which we do not need.
DOCKER_PROBE = "docker ps -a --no-trunc --format " + shlex.quote(
    '{"ID":{{json .ID}},"Names":{{json .Names}},"Image":{{json .Image}},'
    '"State":{{json .State}},"Status":{{json .Status}},"Ports":""}')
PACKAGE_PROBE = r"""if command -v dpkg-query >/dev/null 2>&1; then
    dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\t${Version}\n'
elif command -v rpm >/dev/null 2>&1; then
    rpm -qa --qf 'installed\t%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'
elif command -v pacman >/dev/null 2>&1; then
    pacman -Q
else
    exit 127
fi"""
# Avoid implicit privilege escalation; these are fixed read-only commands.
# An exit code is recorded per probe. Framing encodes stdout so a container
# name or service description cannot masquerade as a section marker.
def scan_command(pro=False):
    commands = [
        ("metrics", METRIC_COMMAND.replace("df -P -k -x tmpfs -x devtmpfs -x squashfs",
                                           "df -P -k -x tmpfs -x devtmpfs -x squashfs || exit 1")),
        ("services", SERVICES_COMMAND + " --full"),
        ("docker", DOCKER_PROBE),
    ]
    if pro:
        commands += [("listeners", "ss -H -lntu"), ("packages", PACKAGE_PROBE)]
    script = """export LC_ALL=C
command -v base64 >/dev/null 2>&1 || exit 127
probe() {
    name=$1
    shift
    if command -v timeout >/dev/null 2>&1; then
        output=$(timeout -k 1 5 "$@" 2>/dev/null)
        rc=$?
    else
        output=$("$@" 2>/dev/null)
        rc=$?
    fi
    printf 'HG %s %s\n' "$name" "$rc"
    printf '%s' "$output" | base64 | tr -d '\n'
    printf '\n'
}
"""
    script += "\n".join("probe " + name + " sh -c " + shlex.quote(cmd) for name, cmd in commands)
    script += "\nprintf 'HG END\n'\n"
    return shlex.join(["sh", "-c", script])

def docker_admin_command(password=False):
    from .core import admin_command
    return admin_command(DOCKER_PROBE, password)

def _plain(value, limit=512):
    if not isinstance(value, str) or not value or len(value) > limit or any(not c.isprintable() for c in value):
        raise ValueError("Invalid inventory field")
    return value

def _rows(raw):
    rows = [line for line in raw.splitlines() if line.strip()]
    if len(rows) > MAX_ROWS:
        raise ValueError("Too many inventory rows")
    return rows

def _unique(data, key, value):
    if key in data:
        raise ValueError("Duplicate inventory key")
    data[key] = value

def _docker_health(status, state):
    low = status.lower()
    if "(unhealthy)" in low: return "unhealthy"
    if state == "restarting": return "restarting"
    if state == "dead": return "dead"
    exit_match = re.match(r"Exited \((-?\d+)\)", status, re.I)
    if state == "exited" and exit_match and int(exit_match.group(1)) != 0:
        return "failed exit " + exit_match.group(1)
    if "(health: starting)" in low: return "starting"
    if "(healthy)" in low: return "healthy"
    return state

def _parse_section(kind, raw):
    data = {}
    if kind == "metrics":
        s = parse_metrics(raw)
        disk_lines=raw.split("@@DISK\n",1)[1].split("@@END",1)[0].splitlines()
        complete=bool(s.disks and any(d.mount=="/" for d in s.disks) and len(s.disks)==len(disk_lines)-1)
        # A missing root filesystem/already filtered mount list does not
        # invalidate useful CPU/RAM observations, but is not full coverage.
        # Store only threshold state, mount and usage; raw /proc is not saved.
        disks = {}
        for d in s.disks:
            if d.total_kib <= 0 or not 0 <= d.percent <= 1000: raise ValueError("Invalid disk usage")
            _unique(disks, _plain(d.mount), d.percent)
        return {"cpu": round(s.cpu, 1), "memory": round(s.memory, 1), "disks": disks, "disk_complete": complete,
                "load": s.load, "uptime": s.uptime, "memory_total_kib": s.memory_total_kib,
                "root_available_kib": next((d.available_kib for d in s.disks if d.mount=="/"),None)}
    if kind == "services":
        rows = _rows(raw)
        parsed = parse_services(raw)
        if len(rows) != len(parsed): raise ValueError("Unrecognized systemd rows")
        for r in parsed:
            _unique(data, _plain(r["name"]), [_plain(r["load"]), _plain(r["active"]), _plain(r["sub"])])
    elif kind == "docker":
        rows = _rows(raw)
        parsed = parse_docker(raw)
        if len(rows) != len(parsed): raise ValueError("Incomplete Docker rows")
        for r in parsed:
            if not re.fullmatch(r"[0-9a-fA-F]{12,64}", r["id"]): raise ValueError("Invalid Docker ID")
            state = _plain(r["state"])
            if state not in {"created","running","paused","restarting","removing","exited","dead"}:
                raise ValueError("Unknown Docker state")
            health = _docker_health(_plain(r["status"]), state)
            _unique(data, _plain(r["name"]), [r["id"], _plain(r["image"]), state, health])
    elif kind == "listeners":
        for line in _rows(raw):
            parts = line.split()
            if len(parts) < 6 or parts[0] not in ("tcp","udp"):
                raise ValueError("Unexpected ss output")
            addr = _plain(parts[4])
            if ":" not in addr: raise ValueError("Missing listener endpoint")
            # Several sockets can legitimately share an endpoint; don't call
            # that a conflict. Track presence only.
            data[parts[0] + " " + addr] = "listening"
    elif kind == "packages":
        for line in _rows(raw):
            fields = line.split("\t")
            if len(fields)==3:
                status,name,version = fields
                if status != "installed": continue
            elif len(fields)==1 and len(line.split())==2:
                name,version = line.split()
            else: raise ValueError("Unexpected package output")
            name,version = _plain(name),_plain(version)
            # RPM can keep several versions (e.g. kernels) installed.
            data.setdefault(name, [])
            if version not in data[name]: data[name].append(version)
        if not data: raise ValueError("Empty installed-package inventory")
        data = {k: sorted(v) for k,v in data.items()}
    else:
        raise ValueError("Unknown probe")
    return data

def section(kind, code, raw, scope="normal", now=None):
    result = {"status": "ok", "scope": scope, "time": int(time.time() if now is None else now), "data": {}}
    if code != 0:
        result["status"] = "unavailable" if code==127 else "inaccessible"
        return result
    try:
        result["data"] = _parse_section(kind, raw)
        if kind=="metrics" and not result["data"]["disk_complete"]: result["status"]="partial"
    except (HarborError, ValueError, KeyError, IndexError, TypeError, OverflowError, AttributeError):
        result["status"] = "invalid"
    return result

def parse_scan(result, pro=False, now=None):
    code,out,_err = result
    if code:
        raise HarborError("HarborGuard probe did not finish. Check that the remote shell has standard Linux tools.")
    expected = BASIC + (ADVANCED if pro else ())
    lines = out.splitlines()
    # The last newline of a blank section is intentional.
    if len(lines)!=2*len(expected)+1 or lines[-1]!="HG END":
        raise HarborError("Incomplete HarborGuard response. No results or baseline were saved.")
    report = {}
    for pos,kind in enumerate(expected):
        match = re.fullmatch(r"HG "+kind+r" (\d{1,3})",lines[2*pos])
        if not match or int(match[1])>255:
            raise HarborError("Invalid HarborGuard probe framing.")
        try:
            raw = base64.b64decode(lines[2*pos+1], validate=True).decode("utf-8", errors="strict")
        except (binascii.Error,UnicodeError) as exc:
            raise HarborError("Invalid HarborGuard probe encoding.") from exc
        report[kind] = section(kind,int(match[1]),raw,now=now)
    return report

def findings(report):
    """Evidence-based findings; no invented causality or automatic repair."""
    items = []
    def issue(level, kind, title, evidence, advice):
        items.append({"level":level,"kind":kind,"title":title,"evidence":evidence,"advice":advice})
    metrics=report.get("metrics",{})
    if metrics.get("status") in ("ok","partial"):
        d=metrics["data"]
        for key,name in (("cpu","CPU"),("memory","Memory")):
            if d[key]>=90:
                issue("warning","metrics",name+" pressure",f"{d[key]:.1f}% used at scan time.",
                      "Check the busiest processes in Terminal (top). A single sample is not proof of sustained load.")
        for mount,pct in sorted(d["disks"].items()):
            if pct>=85:
                issue("critical" if pct>=95 else "warning","metrics","Low space: "+mount,
                      f"Filesystem reports {pct}% used.",
                      "Review large directories and verify backups before removing or moving any data.")
    for kind in ("services","docker"):
        s=report.get(kind,{})
        if s.get("status")!="ok": continue
        for name,value in sorted(s["data"].items()):
            if kind=="services" and value[1]=="failed":
                issue("critical",kind,"Failed service: "+name,"Systemd reports failed / "+value[2]+".",
                      "Inspect status and recent logs in Services. Check dependent applications before restarting.")
            elif kind=="docker" and (value[3] in ("unhealthy","restarting","dead") or value[3].startswith("failed exit ")):
                issue("critical" if value[3] in ("unhealthy","dead") else "warning",kind,"Container issue: "+name,
                      "Docker reports "+value[3]+". Image: "+value[1],
                      "Inspect container logs and recent changes in Containers. Check storage and dependencies before restarting or redeploying.")
    return sorted(items,key=lambda i: (i["level"]!="critical",i["kind"],i["title"]))

def coverage(report, pro=False):
    kinds=BASIC+(ADVANCED if pro else ())
    return sum(report.get(k,{}).get("status")=="ok" for k in kinds),len(kinds)

def _baseline(kind, data):
    # Threshold states avoid meaningless every-scan CPU/disk change noise.
    if kind=="metrics":
        return {mount: "critical" if pct>=95 else "warning" if pct>=85 else "normal"
                for mount,pct in data["disks"].items()}
    return data

def _describe(kind, value):
    if kind=="docker":
        # Include short ID so replacing a container on the same tag is visible.
        return value[1]+" • "+value[2]+"/"+value[3]+" • ID "+value[0][:12]
    if isinstance(value,list): return " / ".join(value)
    return str(value)

def compare(kind, old, new, when):
    events=[]
    for key in sorted(set(old)|set(new)):
        if key not in old: text=key+" added: "+_describe(kind,new[key])
        elif key not in new: text=key+" no longer observed: "+_describe(kind,old[key])
        elif old[key]!=new[key]:
            text=key+": "+_describe(kind,old[key])+" → "+_describe(kind,new[key])
        else: continue
        events.append({"time":when,"kind":kind,"text":text[:1600]})
    # Keep the complete new baseline, but bound one huge update's display.
    if len(events)>100:
        return events[:99]+[{"time":when,"kind":kind,"text":f"{len(events)-99} additional changes observed (display capped)."}]
    return events

def history_path(root, profile_id):
    if not re.fullmatch(r"[0-9a-f]{32}",profile_id):
        raise HarborError("Invalid profile ID.")
    return Path(root)/"harborguard"/(profile_id+".json")

def load_history(root, profile_id):
    path=history_path(root,profile_id)
    if not path.exists(): return {"version":1,"baseline":{},"events":[]}
    try:
        if path.stat().st_size>MAX_FILE: raise ValueError()
        doc=json.loads(path.read_text())
        if doc["version"]!=1 or not isinstance(doc["baseline"],dict) or not isinstance(doc["events"],list): raise ValueError()
        if len(doc["events"])>MAX_EVENTS: raise ValueError()
        for kind,b in doc["baseline"].items():
            if kind not in BASIC+ADVANCED or b["scope"] not in ("normal","sudo") or not isinstance(b["data"],dict) or not isinstance(b["time"],int): raise ValueError()
            if len(b["data"])>MAX_ROWS: raise ValueError()
            for key,value in b["data"].items():
                _plain(key,1024)
                if kind=="metrics" and value not in ("critical","warning","normal"): raise ValueError()
                if kind=="listeners" and value!="listening": raise ValueError()
                if kind in ("services","docker","packages"):
                    if not isinstance(value,list) or not value or len(value)>128: raise ValueError()
                    if kind=="services" and len(value)!=3 or kind=="docker" and len(value)!=4: raise ValueError()
                    for v in value: _plain(v)
        for event in doc["events"]:
            if event["kind"] not in BASIC+ADVANCED or not isinstance(event["time"],int) or not isinstance(event["text"],str) or len(event["text"])>1600: raise ValueError()
        return doc
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        raise HarborError("Could not read HarborGuard history. The original file is preserved.") from exc

def record_scan(root, profile_id, report, *, pro):
    if not pro: raise HarborError("Pro is required to record HarborGuard history.")
    doc=load_history(root,profile_id)
    events=[]
    for kind, s in report.items():
        if kind not in BASIC+ADVANCED or s["status"]!="ok": continue
        new=_baseline(kind,s["data"])
        old=doc["baseline"].get(kind)
        when=s["time"]
        if old and old["scope"]==s["scope"] and when>=old["time"]:
            events.extend(compare(kind,old["data"],new,when))
        elif old and old["scope"]==s["scope"]:
            continue # Ignore out-of-order observations
        else:
            events.append({"time":when,"kind":kind,"text":"Baseline captured ("+s["scope"]+" access)."})
        doc["baseline"][kind]={"scope":s["scope"],"time":when,"data":new}
    doc["events"]=(doc["events"]+events)[-MAX_EVENTS:]
    encoded=json.dumps(doc,ensure_ascii=True,separators=(",",":"))
    if len(encoded.encode())+1>MAX_FILE: raise HarborError("HarborGuard history exceeds its local 8 MiB limit; previous history kept.")
    atomic_text(history_path(root,profile_id),encoded+"\n")
    return doc
