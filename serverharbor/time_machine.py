"""Opt-in text configuration history and narrowly scoped recovery via pinned SSH.

Only explicitly tracked paths are read. Restore is one existing home-directory
file at a time; no sudo, service actions, or automatic writes. A separate
local rollback point is durably saved before the replacement is attempted.
"""
import base64
import binascii
import difflib
import hashlib
import json
import os
import posixpath
import re
import shlex
import time
import uuid
from pathlib import Path
from .core import HarborError, atomic_text

FILE_LIMIT=128*1024
TRACK_LIMIT=8
POINT_LIMIT=16
STORE_LIMIT=24*1024*1024
DIFF_LIMIT=300*1024
EXTENSIONS=(".yaml",".yml",".json",".toml",".ini",".conf",".cfg",".cnf",".config",
            ".xml",".properties",".service",".timer",".socket",".rules",".list")
NAMES=("Dockerfile","Caddyfile","hosts","fstab")
SENSITIVE_PARTS=(".ssh",".gnupg",".pki",".aws",".kube")
ERRORS={
    "missing":"File or directory not found",
    "inaccessible":"Permission denied or path could not be opened",
    "unsafe_path":"Symlink, restricted path, or unsupported file type",
    "too_large":"File exceeds 128 KiB",
    "not_text":"Not supported UTF-8 text",
    "changed":"File changed during inspection",
    "unsupported":"Read failed or file cannot be inspected",
}
TOKEN_KEYS=("dev","ino","mtime_ns","ctime_ns","size","uid","gid","mode","nlink","parent_dev","parent_ino")
HEX=re.compile(r"[0-9a-f]{64}\Z")
ID_RE=re.compile(r"[0-9a-f]{32}\Z")

def tracked_path(value):
    if not isinstance(value,str) or not value.startswith("/") or len(value.encode("utf-8",errors="replace"))>1024:
        raise HarborError("Enter an absolute remote configuration path (up to 1,024 bytes).")
    if not all(c.isprintable() for c in value):
        raise HarborError("Path contains an unsupported character.")
    parts=value.split("/")[1:]
    if any(p in ("",".","..") for p in parts) or parts[0] in ("proc","sys","dev","run") or any(p in SENSITIVE_PARTS for p in parts):
        raise HarborError("Use a canonical path without links, traversal or sensitive directories.")
    if parts[-1].startswith(".env") or not (parts[-1].lower().endswith(EXTENSIONS) or parts[-1] in NAMES):
        raise HarborError("Choose a supported text configuration file, not a credential or an arbitrary file.")
    return value

def point_label(value):
    if not isinstance(value,str) or len(value)>80 or not value.strip() or not all(c.isprintable() for c in value):
        raise HarborError("Recovery point name must be 1–80 printable characters.")
    return value.strip()

def text_bytes(data):
    if not isinstance(data,bytes) or len(data)>FILE_LIMIT:
        raise HarborError("Configuration is larger than 128 KiB.")
    try: text=data.decode("utf-8")
    except UnicodeError as exc: raise HarborError("Invalid UTF-8 configuration.") from exc
    if any(ord(c)<32 and c not in "\r\n\t" or ord(c)==127 for c in text):
        raise HarborError("Binary or control-character configuration is not supported.")
    return text

def digest(data): return hashlib.sha256(data).hexdigest()

def machine_path(root,profile_id):
    if not isinstance(profile_id,str) or not ID_RE.fullmatch(profile_id):
        raise HarborError("Invalid Time Machine profile.")
    return Path(root)/"time-machine"/(profile_id+".json")

def scope_for(destination,host_key):
    # Same endpoint, SSH username and pinned host key only. A display-name
    # edit is harmless; account edits or key changes cannot reuse the archive.
    if not isinstance(host_key,bytes) or not 1<=len(host_key)<=16384:
        raise HarborError("Verify the server host key before using Time Machine.")
    return digest(destination.encode()+b"\x00"+host_key)

def ok_entry(path,data,token,restorable=False):
    text_bytes(data)
    return validate_entry({"path":path,"status":"ok","data":base64.b64encode(data).decode("ascii"),
                           "sha256":digest(data),"token":token,"restorable":restorable})

def entry_bytes(entry):
    if entry.get("status")!="ok": raise HarborError("No saved file contents for this entry.")
    try: data=base64.b64decode(entry["data"],validate=True)
    except (KeyError,TypeError,ValueError,binascii.Error) as exc: raise HarborError("Invalid stored configuration bytes.") from exc
    text_bytes(data)
    if entry.get("sha256")!=digest(data): raise HarborError("Configuration checksum mismatch.")
    return data

def validate_entry(entry):
    if not isinstance(entry,dict): raise HarborError("Invalid configuration entry.")
    path=tracked_path(entry.get("path"))
    if entry.get("status")=="error":
        if set(entry)!={"path","status","code"} or entry["code"] not in ERRORS:
            raise HarborError("Invalid failed configuration entry.")
        return entry
    if entry.get("status")!="ok" or set(entry)!={"path","status","data","sha256","token","restorable"}:
        raise HarborError("Invalid configuration entry fields.")
    data=entry_bytes(entry)
    token=entry["token"]
    if (not isinstance(token,dict) or set(token)!=set(TOKEN_KEYS) or
        any(type(x) is not int or x<0 or x>2**64-1 for x in token.values()) or
        token["size"]!=len(data) or token["mode"]>0o7777 or token["nlink"]<1 or
        type(entry["restorable"]) is not bool):
        raise HarborError("Invalid file identity metadata.")
    return entry

def _validate(doc,scope):
    if not isinstance(doc,dict) or set(doc)!={"version","scope","tracked","points"} or doc["version"]!=1:
        raise HarborError("Unsupported Time Machine archive.")
    if doc["scope"]!=scope:
        raise HarborError("This archive belongs to another SSH account or host key. Original archive preserved; switch back to review it.")
    tracked=doc["tracked"]; points=doc["points"]
    if not isinstance(tracked,list) or len(tracked)>TRACK_LIMIT or len(set(tracked_path(x) for x in tracked))!=len(tracked):
        raise HarborError("Invalid Time Machine tracked paths.")
    if not isinstance(points,list) or len(points)>POINT_LIMIT: raise HarborError("Invalid recovery point list.")
    seen=set()
    for p in points:
        if not isinstance(p,dict) or set(p)!={"id","label","time","kind","files"}:
            raise HarborError("Invalid recovery point.")
        if not isinstance(p["id"],str) or not ID_RE.fullmatch(p["id"]) or p["id"] in seen: raise HarborError("Duplicate or invalid recovery point.")
        seen.add(p["id"]); point_label(p["label"])
        if type(p["time"]) is not int or not 0<=p["time"]<=253402300799 or p["kind"] not in ("manual","before_restore"):
            raise HarborError("Invalid recovery point metadata.")
        files=p["files"]
        if not isinstance(files,list) or not 1<=len(files)<=TRACK_LIMIT:
            raise HarborError("Invalid recovery point files.")
        if len({validate_entry(e)["path"] for e in files})!=len(files) or not any(e["status"]=="ok" for e in files):
            raise HarborError("Incomplete recovery point.")
    return doc

def load_archive(root,profile_id,scope):
    if not isinstance(scope,str) or not HEX.fullmatch(scope): raise HarborError("Invalid Time Machine archive scope.")
    path=machine_path(root,profile_id)
    if not path.exists(): return {"version":1,"scope":scope,"tracked":[],"points":[]}
    try:
        if path.stat().st_size>STORE_LIMIT: raise HarborError("Time Machine archive exceeds its storage limit.")
        return _validate(json.loads(path.read_text()),scope)
    except HarborError: raise
    except (ValueError,KeyError,TypeError,OSError,UnicodeError) as exc:
        raise HarborError("Time Machine archive could not be read; original file preserved.") from exc

def save_archive(root,profile_id,scope,doc,*,pro):
    if not pro: raise HarborError("Time Machine requires Pro.")
    _validate(doc,scope)
    path=machine_path(root,profile_id)
    content=json.dumps(doc,separators=(",",":"),ensure_ascii=True)+"\n"
    if len(content.encode())>STORE_LIMIT: raise HarborError("Archive is full. Delete an old recovery point first.")
    atomic_text(path,content)
    # The rollback point must be committed before sending a remote mutation.
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
    return doc

def track(root,profile_id,scope,path,*,pro,remove=False):
    if not pro: raise HarborError("Time Machine requires Pro.")
    path=tracked_path(path)
    doc=load_archive(root,profile_id,scope)
    if remove:
        if path in doc["tracked"]: doc["tracked"].remove(path)
    elif path not in doc["tracked"]:
        if len(doc["tracked"])>=TRACK_LIMIT: raise HarborError("Track up to eight files per server.")
        doc["tracked"].append(path)
    return save_archive(root,profile_id,scope,doc,pro=pro)

def add_point(root,profile_id,scope,name,entries,*,pro,kind="manual",now=None):
    if not pro: raise HarborError("Time Machine requires Pro.")
    doc=load_archive(root,profile_id,scope)
    if len(doc["points"])>=POINT_LIMIT:
        raise HarborError("Sixteen recovery points already saved. Remove one before capturing or restoring.")
    p={"id":uuid.uuid4().hex,"label":point_label(name),"time":int(time.time() if now is None else now),"kind":kind,
       "files":entries}
    doc["points"].append(p)
    save_archive(root,profile_id,scope,doc,pro=pro)
    return p

def delete_point(root,profile_id,scope,point_id,*,pro):
    if not pro: raise HarborError("Time Machine requires Pro.")
    doc=load_archive(root,profile_id,scope)
    if not any(p["id"]==point_id for p in doc["points"]): raise HarborError("Recovery point no longer exists.")
    doc["points"]=[p for p in doc["points"] if p["id"]!=point_id]
    return save_archive(root,profile_id,scope,doc,pro=pro)

def get_entry(doc,point_id,path):
    for point in doc["points"]:
        if point["id"]==point_id:
            for entry in point["files"]:
                if entry["path"]==path and entry["status"]=="ok": return entry
    raise HarborError("Saved configuration is unavailable.")

def prior_entry(doc,point_id,path):
    for index,p in enumerate(doc["points"]):
        if p["id"]==point_id:
            for old in reversed(doc["points"][:index]):
                for entry in old["files"]:
                    if entry["path"]==path and entry["status"]=="ok": return old,entry
            return None
    return None

def check_drift(doc,entries):
    """Return metadata only; live configuration bytes are not persisted."""
    latest={}
    for point in reversed(doc["points"]):
        for item in point["files"]:
            if item["status"]=="ok" and item["path"] not in latest: latest[item["path"]]=item
    states={}
    for e in entries:
        validate_entry(e)
        path=e["path"]
        old=latest.get(path)
        if e["status"]=="error": status=ERRORS[e["code"]]
        elif old is None: status="No saved baseline"
        elif e["sha256"]!=old["sha256"]: status="Content changed"
        elif any(e["token"][k]!=old["token"][k] for k in ("uid","gid","mode")): status="Permissions or ownership changed"
        else: status="Matches latest saved contents"
        states[path]=status
    return states

def compare(before,after,before_name="Current",after_name="Saved"):
    a,b=entry_bytes(before),entry_bytes(after)
    if before["path"]!=after["path"]: raise HarborError("Compare the same tracked path only.")
    if a==b: return "No content changes. Checksums match.",True
    aa=text_bytes(a).splitlines(keepends=True); bb=text_bytes(b).splitlines(keepends=True)
    if len(aa)+len(bb)>6000:
        return "File has too many lines for a bounded review. Inspect the saved contents manually; direct restore is disabled.",False
    out=[]
    for line in difflib.unified_diff(aa,bb,fromfile=before_name,tofile=after_name,n=3):
        out.append(line if line.endswith("\n") else line+"\n\\ No newline at end of file\n")
    diff="".join(out).replace("\r","␍")
    if len(diff.encode("utf-8"))>DIFF_LIMIT:
        return "Comparison exceeds the display limit. Inspect both files manually; direct restore is disabled.",False
    return diff or "Bytes differ (check line endings).",bool(diff)

# Never shell-interpolate paths or configuration bytes. For restore the bytes
# and expected token are carried only through stdin.
REMOTE_SCRIPT=r'''
import os,sys,stat,hashlib,json,base64,secrets,pwd
LIMIT=131072
EXT=(".yaml",".yml",".json",".toml",".ini",".conf",".cfg",".cnf",".config",".xml",".properties",".service",".timer",".socket",".rules",".list")
NAMES=("Dockerfile","Caddyfile","hosts","fstab")
SENSITIVE=(".ssh",".gnupg",".pki",".aws",".kube")
class Refuse(Exception): pass
def check(path):
    parts=path.split("/")[1:]
    if (not path.startswith("/") or len(path.encode())>1024 or not all(c.isprintable() for c in path) or
        not parts or any(p in ("",".","..") for p in parts) or parts[0] in ("proc","sys","dev","run") or
        any(p in SENSITIVE for p in parts) or parts[-1].startswith(".env") or
        not (parts[-1].lower().endswith(EXT) or parts[-1] in NAMES)):
        raise Refuse("unsafe_path")
    return parts
def parent(path):
    parts=check(path)
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
    try:
        for component in parts[:-1]:
            new=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd=new
        return fd,parts[-1]
    except:
        os.close(fd); raise
def token(s,p):
    return dict(dev=s.st_dev,ino=s.st_ino,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns,size=s.st_size,
                uid=s.st_uid,gid=s.st_gid,mode=stat.S_IMODE(s.st_mode),nlink=s.st_nlink,
                parent_dev=p.st_dev,parent_ino=p.st_ino)
def text(data):
    try: s=data.decode("utf-8")
    except UnicodeError: raise Refuse("not_text")
    if any(ord(c)<32 and c not in "\r\n\t" or ord(c)==127 for c in s): raise Refuse("not_text")
def can_restore(path,st,ps,fd):
    # Only in the real login home, existing owner-writable ordinary files.
    # Refuse shared directories, links, ACLs/xattrs, executable and setid files.
    home=pwd.getpwuid(os.geteuid()).pw_dir
    try:
        if home=="/" or os.path.commonpath((home,path))!=home: return False
        if st.st_uid!=os.geteuid() or ps.st_uid!=os.geteuid() or ps.st_mode&0o022: return False
        if st.st_nlink!=1 or not st.st_mode&0o200 or st.st_mode&0o7133: return False
        if os.listxattr(fd): return False
        return True
    except (OSError,ValueError,AttributeError,KeyError): return False
def current(path,d,n):
    # Stat before open: avoid opening FIFOs/devices. O_NOFOLLOW and O_NONBLOCK
    # also protect against a symlink or FIFO swapped in between checks.
    st=os.stat(n,dir_fd=d,follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode): raise Refuse("unsafe_path")
    if st.st_size>LIMIT: raise Refuse("too_large")
    fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno()); p=os.fstat(d)
        if not stat.S_ISREG(s.st_mode) or (st.st_dev,st.st_ino)!=(s.st_dev,s.st_ino): raise Refuse("changed")
        if s.st_size>LIMIT: raise Refuse("too_large")
        before=token(s,p); data=f.read(LIMIT+1)
        if len(data)>LIMIT: raise Refuse("too_large")
        after=token(os.fstat(f.fileno()),os.fstat(d))
        named=token(os.stat(n,dir_fd=d,follow_symlinks=False),os.fstat(d))
        if before!=after or before!=named or len(data)!=s.st_size: raise Refuse("changed")
        text(data)
        return dict(path=path,status="ok",data=base64.b64encode(data).decode("ascii"),
                    sha256=hashlib.sha256(data).hexdigest(),token=before,restorable=can_restore(path,s,p,f.fileno()))
def error_code(exc):
    if isinstance(exc,Refuse): return str(exc)
    if isinstance(exc,FileNotFoundError): return "missing"
    if isinstance(exc,NotADirectoryError): return "unsafe_path"
    if isinstance(exc,PermissionError): return "inaccessible"
    if isinstance(exc,OSError) and exc.errno==40: return "unsafe_path"
    return "unsupported"
def read(path):
    fd=None
    try:
        fd,name=parent(path)
        return current(path,fd,name)
    except (OSError,Refuse,ValueError) as exc: return dict(path=path,status="error",code=error_code(exc))
    finally:
        if fd is not None: os.close(fd)
def restore(path):
    fd=None; temp=None; attempted=False
    try:
        raw=sys.stdin.buffer.read(200001)
        if len(raw)>200000: raise Refuse("invalid_request")
        payload=json.loads(raw)
        if set(payload)!={"expected","sha256","data","target_sha256"}: raise Refuse("invalid_request")
        data=base64.b64decode(payload["data"],validate=True)
        if len(data)>LIMIT or hashlib.sha256(data).hexdigest()!=payload["target_sha256"]: raise Refuse("invalid_request")
        text(data)
        fd,name=parent(path)
        old=current(path,fd,name)
        if not old["restorable"]: raise Refuse("not_restorable")
        if old["token"]!=payload["expected"] or old["sha256"]!=payload["sha256"]: raise Refuse("changed")
        if old["sha256"]==payload["target_sha256"]: raise Refuse("unchanged")
        # Stage beside the destination to guarantee same-filesystem rename.
        candidate=".serverharbor-restore-"+secrets.token_hex(16)
        tf=os.open(candidate,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        temp=candidate
        with os.fdopen(tf,"wb") as f:
            if os.fstat(f.fileno()).st_gid!=old["token"]["gid"]:
                os.fchown(f.fileno(),-1,old["token"]["gid"])
            os.fchmod(f.fileno(),old["token"]["mode"])
            if os.listxattr(f.fileno()): raise Refuse("not_restorable")
            f.write(data); f.flush(); os.fsync(f.fileno())
        # Rewalk the original path and inspect current content/identity again.
        # This is a stale-write guard, not an OS-level compare-and-swap; a
        # noncooperating writer could still race the final rename.
        newfd,newname=parent(path)
        try:
            latest=current(path,newfd,newname)
            if not latest["restorable"] or latest["token"]!=old["token"] or latest["sha256"]!=old["sha256"]:
                raise Refuse("changed")
            if token(os.stat(name,dir_fd=fd,follow_symlinks=False),os.fstat(fd))!=old["token"]:
                raise Refuse("changed")
            attempted=True
            os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)
            temp=None
            os.fsync(fd)
            verified=read(path)
            if verified["status"]!="ok" or verified["sha256"]!=payload["target_sha256"] or any(verified["token"][k]!=old["token"][k] for k in ("uid","gid","mode","parent_dev","parent_ino")):
                raise Refuse("verification_failed")
        finally: os.close(newfd)
        return dict(status="restored",sha256=verified["sha256"])
    except (OSError,Refuse,ValueError,TypeError,KeyError) as exc:
        reason=str(exc) if isinstance(exc,Refuse) else error_code(exc)
        if attempted: return dict(status="uncertain",code="verification_failed")
        return dict(status="refused",code=reason)
    finally:
        if fd is not None:
            if temp is not None:
                try: os.unlink(temp,dir_fd=fd)
                except OSError: pass
            os.close(fd)
if sys.argv[1]=="read" and 1<=len(sys.argv[2:])<=8:
    print(json.dumps({"version":1,"files":[read(path) for path in sys.argv[2:]]}))
elif sys.argv[1]=="restore" and len(sys.argv)==3:
    print(json.dumps(restore(sys.argv[2])))
else: sys.exit(2)
'''

def capture_command(paths):
    paths=list(paths)
    if not 1<=len(paths)<=TRACK_LIMIT or len({tracked_path(p) for p in paths})!=len(paths):
        raise HarborError("Choose one to eight distinct tracked paths.")
    return shlex.join(["python3","-c",REMOTE_SCRIPT,"read",*paths])

def parse_capture(result,paths):
    rc,out,_err=result
    if rc or len(out.encode())>2*1024*1024:
        raise HarborError("Configuration read did not complete. Remote Python 3 is required.")
    try:
        d=json.loads(out)
        if set(d)!={"version","files"} or d["version"]!=1 or not isinstance(d["files"],list): raise ValueError()
        entries=[validate_entry(x) for x in d["files"]]
        if [e["path"] for e in entries]!=list(paths): raise ValueError()
        return entries
    except (ValueError,TypeError,KeyError,HarborError) as exc:
        raise HarborError("Invalid configuration capture response; nothing saved.") from exc

def restore_request(current,saved):
    validate_entry(current); validate_entry(saved)
    if current["status"]!="ok" or saved["status"]!="ok" or not current["restorable"] or current["path"]!=saved["path"]:
        raise HarborError("Direct restore is not supported for this file or location.")
    if current["sha256"]==saved["sha256"]: raise HarborError("Files already match.")
    _,complete=compare(current,saved)
    if not complete: raise HarborError("Review cannot be completed safely.")
    payload={"expected":current["token"],"sha256":current["sha256"],"data":saved["data"],"target_sha256":saved["sha256"]}
    return shlex.join(["python3","-c",REMOTE_SCRIPT,"restore",current["path"]]),json.dumps(payload,separators=(",",":")).encode()

def parse_restore(result,target_sha):
    rc,out,_err=result
    if rc: return "uncertain","Remote connection or command failed; check the current file before trying again."
    try:
        d=json.loads(out)
        if d=={"status":"restored","sha256":target_sha}: return "restored","File contents and ownership/mode verified. No service was restarted."
        if isinstance(d,dict) and d.get("status")=="refused" and set(d)=={"status","code"}:
            code=d["code"]
            return "refused",{"changed":"The remote file changed since review. No replacement was made.",
                "not_restorable":"Remote safety restrictions refused this file.",
                "unchanged":"The file already matches.","invalid_request":"Invalid restore request."}.get(code,ERRORS.get(code,"Remote safety checks refused the replacement."))
    except (TypeError,ValueError,KeyError): pass
    return "uncertain","Replacement outcome could not be verified. Inspect the remote file and the saved rollback point; do not retry blindly."

def perform_restore(root,profile_id,scope,point_id,path,current,runner,pro_check):
    """Only call after explicit review/confirmation. Recheck Pro before write."""
    if not pro_check(): raise HarborError("Time Machine requires Pro.")
    doc=load_archive(root,profile_id,scope)
    saved=get_entry(doc,point_id,path)
    cmd,payload=restore_request(current,saved)
    backup=add_point(root,profile_id,scope,"Before restore: "+posixpath.basename(path)[:60],
                     [current],pro=pro_check(),kind="before_restore")
    verified=load_archive(root,profile_id,scope)
    if get_entry(verified,backup["id"],path)!=current: raise HarborError("Rollback point verification failed; no replacement attempted.")
    if not pro_check(): return "refused","Pro expired before the write. No replacement was attempted.",backup
    try: result=runner(cmd,payload,35,False)
    except (HarborError,OSError): return "uncertain","SSH restore could not be verified. Check the remote file and the saved rollback point; no automatic retry.",backup
    state,msg=parse_restore(result,saved["sha256"])
    return state,msg,backup
