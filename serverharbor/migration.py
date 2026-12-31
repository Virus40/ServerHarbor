"""Opt-in, pinned-SSH migration with read-only planning and private staging.

The desktop relays bounded chunks in memory; files never touch local disk.
Source is read-only. Target writes only a new owner-private staging directory.
No cutover, install, service changes, overwrites or automatic cleanup.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import shlex
import time
import uuid
from pathlib import Path
from .core import HarborError, atomic_text

MAX_ROOTS=8
MAX_ENTRIES=512
MAX_FILE=128*1024*1024
MAX_TOTAL=512*1024*1024
CHUNK=2*1024*1024
MAX_BATCH=24
PLAN_AGE=600
JOURNAL_LIMIT=40
RESERVE=16*1024*1024
HEX=re.compile(r"[0-9a-f]{64}\Z")
ID=re.compile(r"[0-9a-f]{32}\Z")
TOKEN=("dev","ino","size","mtime_ns","ctime_ns","mode","uid","gid","nlink")
SENSITIVE={".ssh",".gnupg",".pki",".aws",".kube",".password-store","shadow","gshadow","id_rsa","id_ed25519","id_ecdsa","id_dsa"}
BLOCKED_ROOTS={"proc","sys","dev","run"}

def path_check(path):
    if not isinstance(path,str) or not path.startswith("/") or len(path.encode("utf-8",errors="replace"))>1024 or not all(c.isprintable() for c in path):
        raise HarborError("Enter canonical absolute source paths (up to 1,024 bytes).")
    parts=path.split("/")[1:]
    if not parts or any(p in ("",".","..") for p in parts) or parts[0] in BLOCKED_ROOTS or any(p in SENSITIVE or p.startswith(".env") for p in parts):
        raise HarborError("Path is restricted, sensitive or not canonical. Select explicit configuration or data paths.")
    if any(p==".docker" for p in parts) and parts[-1]=="config.json":
        raise HarborError("Docker credential configuration is not migrated.")
    if parts[:2]==["etc","ssh"] or any(p.startswith("ssh_host_") for p in parts):
        raise HarborError("SSH host keys and configuration are not migrated.")
    return path

def roots_check(roots):
    if not isinstance(roots,(tuple,list)) or not 1<=len(roots)<=MAX_ROOTS:
        raise HarborError("Select 1–8 explicit source files or directories.")
    paths=sorted({path_check(p) for p in roots})
    if len(paths)!=len(roots) or any(b.startswith(a+"/") for a in paths for b in paths if a!=b):
        raise HarborError("Remove duplicate or overlapping source selections.")
    return paths

def canonical(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()

def digest(data): return hashlib.sha256(data).hexdigest()

def manifest_check(entries,roots):
    if not isinstance(entries,list) or not 1<=len(entries)<=MAX_ENTRIES: raise HarborError("Migration inventory limit exceeded or empty.")
    paths=set(); total=0; result=[]
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"path","kind","token","sha256"}: raise HarborError("Invalid migration inventory.")
        path=path_check(e["path"])
        if path in paths or not any(path==r or path.startswith(r+"/") for r in roots): raise HarborError("Unexpected or duplicate migration path.")
        paths.add(path)
        t=e["token"]
        if not isinstance(t,dict) or set(t)!=set(TOKEN) or any(type(v) is not int or not 0<=v<2**64 for v in t.values()) or t["mode"]>0o177777 or t["nlink"]<1: raise HarborError("Invalid migration file metadata.")
        if e["kind"]=="file":
            if t["size"]>MAX_FILE or not isinstance(e["sha256"],str) or not HEX.fullmatch(e["sha256"]) or t["mode"]&0o170000!=0o100000:
                raise HarborError("Invalid or oversized source file.")
            total+=t["size"]
        elif e["kind"]=="dir":
            if e["sha256"] is not None or t["mode"]&0o170000!=0o040000: raise HarborError("Invalid directory inventory.")
        else: raise HarborError("Unsupported migration entry.")
        result.append(e)
    if not all(r in paths for r in roots) or total>MAX_TOTAL: raise HarborError("Migration inventory incomplete or exceeds 512 MiB.")
    kinds={e["path"]:e["kind"] for e in result}
    for e in result:
        parent=e["path"].rsplit("/",1)[0]
        if e["path"] not in roots and kinds.get(parent)!="dir": raise HarborError("Migration inventory has a missing directory parent.")
    return sorted(result,key=lambda e:e["path"]),total

# Both remote endpoints execute the same fixed Python program with request
# data in stdin, never interpolated into a shell. No privileged operations.
REMOTE_SCRIPT=r'''
import os,sys,stat,json,hashlib,base64,re,pwd,shutil,platform,subprocess
MAX_ENTRIES=512
MAX_FILE=128*1024*1024
MAX_TOTAL=512*1024*1024
CHUNK=2*1024*1024
MAX_BATCH=24
RESERVE=16*1024*1024
TOKEN=("dev","ino","size","mtime_ns","ctime_ns","mode","uid","gid","nlink")
PRIVATE={".ssh",".gnupg",".pki",".aws",".kube",".password-store","shadow","gshadow","id_rsa","id_ed25519","id_ecdsa","id_dsa"}
DFLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
FFLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
class Refuse(Exception): pass
def require(ok,msg):
    if not ok: raise Refuse(msg)
def canonical(v): return json.dumps(v,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()
def token(s): return dict(zip(TOKEN,(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_gid,s.st_nlink)))
def clean(p):
    require(isinstance(p,str) and p.startswith("/") and len(p.encode())<=1024 and all(c.isprintable() for c in p),"Invalid source path.")
    parts=p.split("/")[1:]
    require(all(q not in ("",".","..") and q not in PRIVATE and not q.startswith(".env") for q in parts) and parts[0] not in ("proc","sys","dev","run"),"Restricted or noncanonical path.")
    require(not (".docker" in parts and parts[-1]=="config.json") and parts[:2]!=["etc","ssh"] and not any(q.startswith("ssh_host_") for q in parts),"Credential or host-key path refused.")
    return parts
def open_dir(parts,start=None,create=False,private=False):
    d=os.open("/",DFLAGS) if start is None else os.dup(start)
    try:
        for part in parts:
            if create:
                try: os.mkdir(part,0o700,dir_fd=d)
                except FileExistsError: pass
            n=os.open(part,DFLAGS,dir_fd=d); os.close(d); d=n
            if private:
                s=os.fstat(d); require(s.st_uid==os.getuid() and s.st_mode&0o077==0,"Staging directory is not owner-private.")
        return d
    except BaseException:
        os.close(d); raise
def hash_fd(fd):
    h=hashlib.sha256(); length=0
    while True:
        b=os.read(fd,1024*1024)
        if not b: break
        length+=len(b); require(length<=MAX_FILE,"File grew beyond the size limit.")
        h.update(b)
    return h.hexdigest()
def open_file(path):
    parts=clean(path); d=open_dir(parts[:-1])
    try: return os.open(parts[-1],FFLAGS,dir_fd=d)
    finally: os.close(d)
def identity():
    try:
        with open("/etc/machine-id","rb") as f: value=f.read(256).strip()
        if re.fullmatch(b"[0-9a-fA-F]{32}",value): return hashlib.sha256(value).hexdigest()
    except OSError: pass
    return ""
def home():
    p=pwd.getpwuid(os.getuid()).pw_dir
    require(p.startswith("/") and p!="/" and len(p.encode())<=1024,"Invalid remote home.")
    return p
def home_fd():
    p=home()
    parts=p.split("/")[1:]
    require(all(q not in ("",".","..") for q in parts),"Noncanonical remote home.")
    return open_dir(parts)
def available(fd):
    v=os.fstatvfs(fd); return v.f_bavail*v.f_frsize
def probe():
    d=home_fd()
    try: free=available(d)
    finally: os.close(d)
    manager=next((p for p in ("apt-get","dnf","pacman","zypper","apk") if shutil.which(p)),"none")
    projects=[]; docker=bool(shutil.which("docker")); compose=False; project_status="unavailable"
    if docker:
        try:
            v=subprocess.run(["docker","compose","version","--short"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
            compose=v.returncode==0
            if compose:
                v=subprocess.run(["docker","compose","ls","--all","--format","json"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=6)
                if v.returncode==0 and len(v.stdout)<=256*1024:
                    rows=json.loads(v.stdout); projects=[{"name":str(x.get("Name",""))[:120],"files":str(x.get("ConfigFiles",""))[:1000]} for x in rows[:32] if isinstance(x,dict)]
                    project_status="checked"
        except (OSError,subprocess.SubprocessError,ValueError,TypeError): pass
    return {"home":home(),"identity":identity(),"hostname":platform.node()[:128],"os":platform.system()[:64],"arch":platform.machine()[:64],
            "free":free,"docker":docker,"compose":compose,"packages":manager,"projects":projects,"project_status":project_status}
def inventory(roots):
    require(isinstance(roots,list) and 1<=len(roots)<=8,"Select one to eight paths.")
    entries=[]; count=0; total=0
    def visit(parent,name,path):
        nonlocal count,total
        clean(path)
        s=os.stat(name,dir_fd=parent,follow_symlinks=False)
        count+=1; require(count<=MAX_ENTRIES,"Inventory exceeds 512 selected entries.")
        if stat.S_ISDIR(s.st_mode):
            d=os.open(name,DFLAGS,dir_fd=parent)
            try:
                before=token(os.fstat(d)); require(before==token(s),"Directory changed during inspection.")
                entries.append({"path":path,"kind":"dir","token":before,"sha256":None})
                # scandir is bounded instead of listing an arbitrarily huge tree.
                with os.scandir(d) as it:
                    names=[]
                    for x in it:
                        names.append(x.name)
                        require(len(names)+count<=MAX_ENTRIES,"Directory exceeds migration entry limit.")
                for n in sorted(names): visit(d,n,path+"/"+n)
                require(token(os.fstat(d))==before,"Directory changed during inspection.")
            finally: os.close(d)
        elif stat.S_ISREG(s.st_mode):
            fd=os.open(name,FFLAGS,dir_fd=parent)
            try:
                before=token(os.fstat(fd)); require(before==token(s),"File changed during inspection.")
                total+=s.st_size; require(s.st_size<=MAX_FILE and total<=MAX_TOTAL,"File or transfer exceeds size limit.")
                sha=hash_fd(fd)
                require(token(os.fstat(fd))==before,"File changed while hashing.")
                entries.append({"path":path,"kind":"file","token":before,"sha256":sha})
            finally: os.close(fd)
        else: raise Refuse("Symlink or special file in selection. Choose a narrower path.")
    for path in roots:
        parts=clean(path); d=open_dir(parts[:-1])
        try: visit(d,parts[-1],path)
        finally: os.close(d)
    return sorted(entries,key=lambda e:e["path"])
def read_batch(items):
    require(isinstance(items,list) and 1<=len(items)<=MAX_BATCH,"Invalid read batch.")
    total=0; result=[]
    for item in items:
        path=item["path"]; size=item["token"]["size"]; off=item["offset"]; n=item["length"]
        require(type(off) is int and type(n) is int and 0<=off<=size and 0<=n<=CHUNK and off+n<=size,"Invalid chunk bounds.")
        total+=n; require(total<=CHUNK,"Read batch exceeds chunk limit.")
        fd=open_file(path)
        try:
            require(token(os.fstat(fd))==item["token"] and stat.S_ISREG(os.fstat(fd).st_mode),"Source file changed.")
            os.lseek(fd,off,os.SEEK_SET)
            data=b""
            while len(data)<n:
                b=os.read(fd,n-len(data))
                if not b: break
                data+=b
            require(len(data)==n and token(os.fstat(fd))==item["token"],"Source changed during copy.")
        finally: os.close(fd)
        result.append({"path":path,"offset":off,"data":base64.b64encode(data).decode(),"sha256":hashlib.sha256(data).hexdigest()})
    return result
def valid_id(id):
    require(isinstance(id,str) and re.fullmatch(r"[0-9a-f]{32}",id),"Invalid migration ID.")
def staging(id,create=False):
    valid_id(id); d=home_fd()
    try:
        if create:
            try: os.mkdir("ServerHarbor-migrations",0o700,dir_fd=d)
            except FileExistsError: pass
        base=open_dir(["ServerHarbor-migrations"],d,private=True)
        try:
            if create: os.mkdir(id,0o700,dir_fd=base)
            return open_dir([id],base,private=True)
        finally: os.close(base)
    finally: os.close(d)
def compact(entries):
    require(isinstance(entries,list) and 1<=len(entries)<=MAX_ENTRIES,"Invalid manifest.")
    paths=set(); total=0
    for e in entries:
        p=e["path"]; clean(p); require(p not in paths,"Duplicate manifest path."); paths.add(p)
        require(e["kind"] in ("dir","file"),"Unsupported manifest entry.")
        if e["kind"]=="file":
            require(type(e["size"]) is int and 0<=e["size"]<=MAX_FILE and re.fullmatch(r"[0-9a-f]{64}",e["sha256"]),"Invalid file manifest.")
            total+=e["size"]
        else: require(e["size"]==0 and e["sha256"] is None,"Invalid directory manifest.")
    require(total<=MAX_TOTAL,"Migration size limit exceeded.")
    return total
def read_small(d,name,limit=1048576):
    fd=os.open(name,FFLAGS,dir_fd=d)
    try:
        s=os.fstat(fd); require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and 0<=s.st_size<=limit,"Invalid staging metadata.")
        with os.fdopen(os.dup(fd),"rb") as f: return f.read(limit+1)
    finally: os.close(fd)
def create_file(d,name,data):
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=d)
    try:
        with os.fdopen(os.dup(fd),"wb") as f: f.write(data); f.flush(); os.fsync(f.fileno())
    finally: os.close(fd)
    os.fsync(d)
def load_manifest(d):
    raw=read_small(d,"manifest.json"); entries=json.loads(raw)
    compact(entries); return entries
def init(req):
    entries=req["entries"]; total=compact(entries); id=req["id"]
    d=staging(id,True)
    try:
        require(available(d)>=total+RESERVE,"Insufficient space in target staging filesystem.")
        create_file(d,"manifest.json",canonical(entries))
        os.mkdir("files",0o700,dir_fd=d); os.mkdir("parts",0o700,dir_fd=d)
        f=open_dir(["files"],d,private=True)
        try:
            for e in entries:
                parts=clean(e["path"])
                if e["kind"]=="file": parts=parts[:-1]
                dest=open_dir(parts,f,create=True,private=True); os.close(dest)
        finally: os.close(f)
        os.fsync(d)
    finally: os.close(d)
    return {"staged":True}
def write_batch(req):
    d=staging(req["id"]); items=req["items"]
    try:
        manifest={e["path"]:e for e in load_manifest(d)}
        require(isinstance(items,list) and 1<=len(items)<=MAX_BATCH,"Invalid write batch.")
        f=open_dir(["files"],d,private=True); parts=open_dir(["parts"],d,private=True)
        total=0; receipts=[]
        try:
            for item in items:
                path=item["path"]; e=manifest.get(path); require(e is not None and e["kind"]=="file","Unknown destination file.")
                off=item["offset"]; data=base64.b64decode(item["data"],validate=True)
                require(type(off) is int and 0<=off<=e["size"] and len(data)<=CHUNK and off+len(data)<=e["size"] and hashlib.sha256(data).hexdigest()==item["sha256"],"Invalid chunk.")
                total+=len(data); require(total<=CHUNK,"Write batch exceeds chunk limit.")
                leaf=hashlib.sha256(path.encode()).hexdigest()
                flags=os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK
                if off==0: flags|=os.O_CREAT|os.O_EXCL
                fd=os.open(leaf,flags,0o600,dir_fd=parts)
                try:
                    s=os.fstat(fd); require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and s.st_size==off and s.st_mode&0o077==0,"Staging file changed or already exists.")
                    os.lseek(fd,off,os.SEEK_SET)
                    data_view=memoryview(data)
                    while data_view: data_view=data_view[os.write(fd,data_view):]
                    os.fsync(fd)
                finally: os.close(fd)
                end=off+len(data)
                if end==e["size"]:
                    fd=os.open(leaf,FFLAGS,dir_fd=parts)
                    try:
                        s=os.fstat(fd); require(s.st_size==e["size"] and hash_fd(fd)==e["sha256"] and token(s)==token(os.fstat(fd)),"Final staged checksum mismatch.")
                    finally: os.close(fd)
                    names=clean(path); parent=open_dir(names[:-1],f,private=True)
                    try:
                        # link is non-overwriting even when an existing file races the publish.
                        os.link(leaf,names[-1],src_dir_fd=parts,dst_dir_fd=parent,follow_symlinks=False)
                        os.fsync(parent)
                        os.unlink(leaf,dir_fd=parts); os.fsync(parts)
                    finally: os.close(parent)
                receipts.append({"path":path,"end":end,"complete":end==e["size"]})
        finally: os.close(f); os.close(parts)
        return receipts
    finally: os.close(d)
def finish(req):
    d=staging(req["id"])
    try:
        entries=load_manifest(d)
        require(hashlib.sha256(canonical(entries)).hexdigest()==req["manifest_sha"],"Staging manifest changed.")
        f=open_dir(["files"],d,private=True); parts=open_dir(["parts"],d,private=True)
        try:
            require(not os.listdir(parts),"Partial files remain.")
            # Bound the tree walk and reject extra paths or special files.
            expected={}
            for e in entries:
                names=clean(e["path"])
                for i in range(1,len(names)): expected["/".join(names[:i])]="dir"
                expected["/".join(names)]=e["kind"]
            seen=set()
            def verify_tree(directory,prefix=""):
                with os.scandir(directory) as iterator:
                    for item in iterator:
                        name=prefix+item.name
                        require(name in expected and name not in seen,"Unexpected additional staging entry.")
                        seen.add(name)
                        if expected[name]=="dir":
                            child=open_dir([item.name],directory,private=True)
                            try: verify_tree(child,name+"/")
                            finally: os.close(child)
                        else:
                            require(item.is_file(follow_symlinks=False),"Unexpected staging file type.")
            verify_tree(f)
            require(seen==set(expected),"Staging tree is incomplete.")
            # Verify every file against the reviewed manifest without reading
            # or following any other target files.
            for e in entries:
                names=clean(e["path"])
                if e["kind"]=="dir":
                    nd=open_dir(names,f,private=True); os.close(nd); continue
                parent=open_dir(names[:-1],f,private=True)
                try: fd=os.open(names[-1],FFLAGS,dir_fd=parent)
                finally: os.close(parent)
                try:
                    s=os.fstat(fd)
                    require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and s.st_size==e["size"] and s.st_mode&0o077==0 and hash_fd(fd)==e["sha256"] and token(s)==token(os.fstat(fd)),"Destination verification failed.")
                finally: os.close(fd)
        finally: os.close(f); os.close(parts)
        create_file(d,"complete.json",canonical({"id":req["id"],"manifest_sha":req["manifest_sha"],"entries":len(entries)}))
        return {"verified":True,"entries":len(entries)}
    finally: os.close(d)
try:
    raw=sys.stdin.buffer.read(4*1024*1024+1)
    require(len(raw)<=4*1024*1024,"Request exceeds pipe limit.")
    req=json.loads(raw)
    op=req["op"]
    if op=="probe": result=probe()
    elif op=="inventory": result=inventory(req["roots"])
    elif op=="read": result=read_batch(req["items"])
    elif op=="init": result=init(req)
    elif op=="write": result=write_batch(req)
    elif op=="finish": result=finish(req)
    else: raise Refuse("Unknown migration operation.")
    print(json.dumps({"ok":True,"result":result},ensure_ascii=True,separators=(",",":")))
except (Refuse,OSError,ValueError,KeyError,TypeError,UnicodeError) as exc:
    # No raw traceback, command output, or file contents in errors.
    msg=str(exc)[:240] if isinstance(exc,Refuse) else "Remote path, permission, space, or data validation failed."
    print(json.dumps({"ok":False,"error":msg},ensure_ascii=True))
    sys.exit(1)
'''
COMMAND=shlex.join(["python3","-c",REMOTE_SCRIPT])

def request(runner,op,timeout=60,**kwargs):
    raw=canonical({"op":op,**kwargs})
    if len(raw)>4*1024*1024: raise HarborError("Migration request exceeds pipe limit.")
    result=runner(COMMAND,raw,timeout)
    try:
        doc=json.loads(result[1])
        if not isinstance(doc,dict) or type(doc.get("ok")) is not bool: raise ValueError()
    except (ValueError,TypeError,IndexError) as exc: raise HarborError("Migration helper did not return a valid response. Check Python 3 and SSH.") from exc
    if result[0]!=0 or not doc["ok"]:
        message=doc.get("error","Migration operation failed.")
        # Do not expose arbitrary command output or file data.
        if not isinstance(message,str) or len(message)>240 or not all(c.isprintable() for c in message): message="Migration operation failed."
        raise HarborError(message)
    if set(doc)!={"ok","result"}: raise HarborError("Unexpected migration response.")
    return doc["result"]

def probe_check(value):
    if not isinstance(value,dict) or set(value)!={"home","identity","hostname","os","arch","free","docker","compose","packages","projects","project_status"}:
        raise HarborError("Invalid remote readiness response.")
    home=value["home"]
    if not isinstance(home,str) or not home.startswith("/") or len(home.encode())>1024 or not all(c.isprintable() for c in home) or any(x in ("",".","..") for x in home.split("/")[1:]): raise HarborError("Invalid destination home.")
    if value["identity"]!="" and (not isinstance(value["identity"],str) or not HEX.fullmatch(value["identity"])): raise HarborError("Invalid server identity.")
    if type(value["free"]) is not int or not 0<=value["free"]<2**64 or type(value["docker"]) is not bool or type(value["compose"]) is not bool: raise HarborError("Invalid readiness flags.")
    for k in ("hostname","os","arch","packages","project_status"):
        if not isinstance(value[k],str) or len(value[k])>128 or not all(c.isprintable() for c in value[k]): raise HarborError("Invalid readiness information.")
    if value["os"]!="Linux": raise HarborError("Migration currently supports Linux servers only.")
    if not isinstance(value["projects"],list) or len(value["projects"])>32: raise HarborError("Invalid Compose readiness.")
    for p in value["projects"]:
        if not isinstance(p,dict) or set(p)!={"name","files"} or any(not isinstance(v,str) or len(v)>1000 or not all(c.isprintable() for c in v) for v in p.values()): raise HarborError("Invalid Compose project inventory.")
    return value

def pair_check(source,target,total):
    if source["identity"] and source["identity"]==target["identity"]: raise HarborError("Source and destination appear to be the same machine.")
    if target["free"]<total+RESERVE: raise HarborError("Destination home does not have enough free space for private staging.")

def check_active(active):
    if not active(): raise HarborError("Migration stopped or Pro is no longer active.")

def validate_pair_ids(source_scope,target_scope,source_id,target_id):
    if not all(isinstance(x,str) for x in (source_scope,target_scope,source_id,target_id)) or not ID.fullmatch(source_id) or not ID.fullmatch(target_id) or source_id==target_id or source_scope==target_scope or not HEX.fullmatch(source_scope) or not HEX.fullmatch(target_scope):
        raise HarborError("Choose two distinct verified profiles.")

def inspect(source_runner,target_runner,source_scope,target_scope,source_id,target_id,active):
    check_active(active)
    validate_pair_ids(source_scope,target_scope,source_id,target_id)
    source=probe_check(request(source_runner,"probe")); check_active(active)
    target=probe_check(request(target_runner,"probe")); check_active(active)
    pair_check(source,target,0)
    return {"source":source,"target":target,"source_id":source_id,"target_id":target_id,
            "source_scope":source_scope,"target_scope":target_scope}

def compose_paths(project):
    """Only explicit reviewed path suggestions, never auto-include env/data."""
    if not isinstance(project,dict) or not isinstance(project.get("files"),str): return []
    paths=[]
    for value in project["files"].split(","):
        value=value.strip()
        try:
            p=path_check(value)
            if p not in paths: paths.append(p)
        except HarborError: pass
    return paths[:MAX_ROOTS]

def preview(source_runner,target_runner,roots,source_scope,target_scope,source_id,target_id,active,now=None):
    roots=roots_check(roots)
    inspected=inspect(source_runner,target_runner,source_scope,target_scope,source_id,target_id,active)
    source,target=inspected["source"],inspected["target"]
    entries,total=manifest_check(request(source_runner,"inventory",roots=roots),roots)
    pair_check(source,target,total)
    check_active(active)
    return {"id":uuid.uuid4().hex,"time":int(time.time() if now is None else now),"source_id":source_id,"target_id":target_id,
            "source_scope":source_scope,"target_scope":target_scope,"source":source,"target":target,"roots":roots,"entries":entries,"total":total}

def compact_entries(entries):
    return [{"path":e["path"],"kind":e["kind"],"size":e["token"]["size"] if e["kind"]=="file" else 0,"sha256":e["sha256"]} for e in entries]

def batches(entries):
    batch=[]; budget=0
    for e in entries:
        if e["kind"]!="file": continue
        size=e["token"]["size"]; off=0
        while off<size or size==0 and off==0:
            if budget==CHUNK or len(batch)==MAX_BATCH:
                yield batch; batch=[]; budget=0
            n=min(size-off,CHUNK-budget)
            batch.append({"path":e["path"],"token":e["token"],"offset":off,"length":n})
            off+=n; budget+=n
            if size==0: break
    if batch: yield batch

def validate_chunks(items,raw):
    if not isinstance(raw,list) or len(raw)!=len(items): raise HarborError("Source chunk response mismatch.")
    for expected,got in zip(items,raw):
        if not isinstance(got,dict) or set(got)!={"path","offset","data","sha256"} or got["path"]!=expected["path"] or got["offset"]!=expected["offset"] or not isinstance(got["data"],str): raise HarborError("Unexpected source chunk.")
        try: data=base64.b64decode(got["data"],validate=True)
        except (ValueError,binascii.Error) as exc: raise HarborError("Invalid source chunk encoding.") from exc
        if len(data)!=expected["length"] or digest(data)!=got["sha256"]: raise HarborError("Source chunk checksum mismatch.")
    return raw

def journal_dir(root,source_id):
    if not isinstance(source_id,str) or not ID.fullmatch(source_id): raise HarborError("Invalid migration source.")
    return Path(root)/"migration"/source_id

def journal_path(root,source_id,id):
    if not isinstance(id,str) or not ID.fullmatch(id): raise HarborError("Invalid migration ID.")
    return journal_dir(root,source_id)/(id+".json")

def save_journal(root,source_id,row):
    path=journal_path(root,source_id,row["id"])
    if not path.exists() and sum(1 for _ in path.parent.glob("*.json"))>=JOURNAL_LIMIT:
        raise HarborError("Migration history is full. Clear reviewed local records first.")
    atomic_text(path,canonical(row).decode()+"\n")
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def load_journal(root,source_id,source_scope):
    folder=journal_dir(root,source_id); rows=[]
    for path in list(folder.glob("*.json"))[:JOURNAL_LIMIT+1]:
        try:
            if path.stat().st_size>16384: raise ValueError()
            r=json.loads(path.read_text())
            if r["source_scope"]!=source_scope: continue
            if r["id"]!=path.stem or not ID.fullmatch(r["id"]) or not ID.fullmatch(r["target_id"]) or not HEX.fullmatch(r["target_scope"]) or r["status"] not in ("prepared","staging","verified","incomplete","blocked","stopped") or not 0<=r["time"]<=4102444800: raise ValueError()
            if not all(isinstance(r[k],str) and len(r[k])<=1400 and all(c.isprintable() for c in r[k]) for k in ("target","stage","detail")): raise ValueError()
            if type(r["copied"]) is not int or type(r["total"]) is not int or not 0<=r["copied"]<=r["total"]<=MAX_TOTAL: raise ValueError()
            rows.append(r)
        except (OSError,ValueError,KeyError,TypeError) as exc: raise HarborError("Migration history is unreadable. Original record preserved.") from exc
    return sorted(rows,key=lambda r:r["time"],reverse=True)

def execute(plan,root,source_runner,target_runner,active,progress=lambda *_:None,now=None):
    check_active(active)
    validate_pair_ids(plan["source_scope"],plan["target_scope"],plan["source_id"],plan["target_id"])
    now=int(time.time() if now is None else now)
    if type(plan.get("time")) is not int or not 0<=now-plan["time"]<=PLAN_AGE: raise HarborError("Preview expired. Review a new migration plan.")
    if journal_path(root,plan["source_id"],plan["id"]).exists(): raise HarborError("This plan was already attempted. Generate a new preview; do not retry into the same staging directory.")
    roots=roots_check(plan["roots"]); entries,total=manifest_check(plan["entries"],roots)
    if total!=plan["total"]: raise HarborError("Plan size mismatch.")
    source=probe_check(plan["source"]); target=probe_check(plan["target"]); pair_check(source,target,total)
    row={"id":plan["id"],"time":now,"source_scope":plan["source_scope"],"target_id":plan["target_id"],"target_scope":plan["target_scope"],
         "target":target["hostname"],"stage":target["home"]+"/ServerHarbor-migrations/"+plan["id"],"status":"prepared","total":total,"copied":0,"detail":"Rechecking endpoints and source."}
    save_journal(root,plan["source_id"],row)
    def update(status,detail):
        row["status"]=status; row["detail"]=detail
        save_journal(root,plan["source_id"],row)
        progress(row["copied"],total,detail)
    stage_attempted=False
    try:
        check_active(active); current_source=probe_check(request(source_runner,"probe"))
        check_active(active); current_target=probe_check(request(target_runner,"probe"))
        pair_check(current_source,current_target,total)
        if any(current_source[k]!=source[k] or current_target[k]!=target[k] for k in ("home","identity","hostname","arch","os")): raise HarborError("Endpoint readiness changed; preview again.")
        check_active(active)
        latest,_=manifest_check(request(source_runner,"inventory",roots=roots),roots)
        if latest!=entries: raise HarborError("Source inventory changed after preview; preview again.")
        check_active(active)
        compact=compact_entries(entries)
        update("staging","Preparing a new private destination directory.")
        check_active(active)
        stage_attempted=True
        if request(target_runner,"init",id=plan["id"],entries=compact)!={"staged":True}: raise HarborError("Destination staging not confirmed.")
        for b in batches(entries):
            check_active(active)
            chunks=validate_chunks(b,request(source_runner,"read",items=b))
            check_active(active)
            expected=[{"path":x["path"],"end":x["offset"]+x["length"],"complete":x["offset"]+x["length"]==x["token"]["size"]} for x in b]
            if request(target_runner,"write",id=plan["id"],items=chunks)!=expected: raise HarborError("Destination receipt mismatch.")
            row["copied"]+=sum(x["length"] for x in b)
            update("staging","Transferring verified chunks.")
        check_active(active)
        latest,_=manifest_check(request(source_runner,"inventory",roots=roots),roots)
        if latest!=entries: raise HarborError("Source changed during transfer; staging remains incomplete.")
        check_active(active)
        if request(target_runner,"finish",id=plan["id"],manifest_sha=digest(canonical(compact)))!={"verified":True,"entries":len(entries)}:
            raise HarborError("Final destination verification was not confirmed.")
        update("verified","All selected file contents verified on destination. No cutover performed.")
    except (HarborError,OSError) as exc:
        # Never retry mutating operations. A lost SSH response may mean the
        # target wrote something; keep the unique stage and tell the user.
        stopped=not active()
        status="stopped" if stopped else "incomplete" if stage_attempted else "blocked"
        reason=str(exc)[:400] if isinstance(exc,HarborError) else "Local or remote storage operation failed."
        update(status,reason+" "+("Inspect the destination staging path; partial data may remain." if stage_attempted else "No destination staging request was sent."))
    return dict(row)
