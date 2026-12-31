"""Bounded management operations, with no GTK dependency."""
import base64
import json
import re
import shlex
import posixpath
from .core import HarborError, AuthenticationError, ssh_args, admin_command, parse_docker, sudo_needs_password

FREE_LIMIT=2
TRANSFER_LIMIT=4*1024*1024
COMPOSE_LIMIT=256*1024
COMPOSE_EXAMPLE='services:\n  web:\n    image: nginx:stable-alpine\n    ports:\n      - "127.0.0.1:8080:80"\n'

def require_pro(pro):
    if not pro: raise HarborError("This feature requires ServerHarbor Pro.")

def terminal_args(server, known_hosts):
    args=ssh_args(server,known_hosts)
    result=[]
    i=0
    while i<len(args):
        if args[i]=="-o" and args[i+1].split("=")[0] in {"BatchMode","PreferredAuthentications","PasswordAuthentication","KbdInteractiveAuthentication"}:
            i+=2; continue
        result.append("-tt" if args[i]=="-T" else args[i])
        i+=1
    pos=result.index("--")
    result[pos:pos]=["-o","BatchMode=no","-o","PasswordAuthentication=yes","-o","KbdInteractiveAuthentication=yes"]
    return result

class RemoteCommandError(HarborError):
    def __init__(self,result):
        self.result=result
        rc,out,err=result
        super().__init__(f"Exit {rc}: "+(err or out or "No details returned.")[:4000])

def checked(result):
    rc,out,err=result
    if rc: raise RemoteCommandError(result)
    return out

def path_check(path):
    if not isinstance(path,str) or not path or len(path)>4096 or any(ord(c)<32 or ord(c)==127 or 0xD800<=ord(c)<=0xDFFF for c in path):
        raise HarborError("Enter a valid absolute remote path.")
    if path!="~" and not path.startswith("/"): raise HarborError("Use an absolute remote path or ~ for home.")
    return posixpath.normpath(path)

def child_path(directory,name):
    directory=path_check(directory)
    if directory=="~" or not name or name in (".","..") or "/" in name: raise HarborError("Select a directory and enter a single filename.")
    return path_check(posixpath.join(directory,name))

# All inputs are separate, shell-quoted argv; transfers are stdin / stdout only.
FILE_SCRIPT=r"""
import os,sys,stat,json,base64
op,path=sys.argv[1:3]
limit=4194304
if path=='~': path=os.path.expanduser('~')
if op=='list':
    path=os.path.realpath(path)
    rows=[]
    with os.scandir(path) as entries:
        for e in entries:
            if len(rows)>=1000: raise ValueError('Directory exceeds 1,000 entries; open a narrower path.')
            s=e.stat(follow_symlinks=False)
            kind='directory' if stat.S_ISDIR(s.st_mode) else 'file' if stat.S_ISREG(s.st_mode) else 'link' if stat.S_ISLNK(s.st_mode) else 'special'
            rows.append({'name':e.name,'kind':kind,'size':s.st_size})
    print(json.dumps({'path':path,'entries':sorted(rows,key=lambda x:(x['kind']!='directory',x['name'].casefold()))}))
elif op=='mkdir':
    os.mkdir(path,0o700)
elif op=='download':
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size>limit: raise ValueError('Only regular files up to 4 MiB are supported.')
        data=f.read(limit+1)
        if len(data)>limit: raise ValueError('File exceeds 4 MiB.')
        print(base64.b64encode(data).decode('ascii'))
elif op=='upload':
    data=sys.stdin.buffer.read(limit+1)
    if len(data)>limit: raise ValueError('File exceeds 4 MiB.')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb') as f: f.write(data)
    except BaseException:
        os.unlink(path)
        raise
else: raise ValueError('Unknown file operation')
"""

def file_command(op,path):
    if op not in ("list","mkdir","download","upload"): raise HarborError("Unknown file operation.")
    path=path_check(path)
    if path=="~" and op!="list": raise HarborError("Open the home directory before modifying files.")
    return shlex.join(["python3","-c",FILE_SCRIPT,op,path])

def parse_files(result):
    try:
        data=json.loads(checked(result)); path=path_check(data["path"]); rows=data["entries"]
        if not path.startswith("/") or not isinstance(rows,list) or len(rows)>1000: raise ValueError()
        for r in rows:
            if not isinstance(r["name"],str) or r["kind"] not in ("directory","file","link","special") or not isinstance(r["size"],int): raise ValueError()
        return path,rows
    except (ValueError,TypeError,KeyError) as e: raise HarborError("Invalid directory listing.") from e

def decode_download(result):
    try: data=base64.b64decode(checked(result).strip(),validate=True)
    except ValueError as e: raise HarborError("Invalid file transfer response.") from e
    if len(data)>TRANSFER_LIMIT: raise HarborError("File exceeds 4 MiB.")
    return data

def read_local(path):
    with open(path,"rb") as f: data=f.read(TRANSFER_LIMIT+1)
    if len(data)>TRANSFER_LIMIT: raise HarborError("File exceeds 4 MiB.")
    return data

def project_name(name):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}",name): raise HarborError("Project name: 1–32 lowercase letters, digits, hyphens or underscores.")
    return "serverharbor-"+name

COMPOSE_STAGE=r"""
import os,sys,pathlib,tempfile
data=sys.stdin.buffer.read(262145)
if not data or len(data)>262144: raise ValueError('YAML must be 1–256 KiB.')
root=pathlib.Path.home()/'.local/share/serverharbor/compose'
root.mkdir(mode=0o700,parents=True,exist_ok=True)
stage=pathlib.Path(tempfile.mkdtemp(prefix=sys.argv[1]+'-',dir=root))
file=stage/'compose.yaml'
with file.open('xb') as f:
    os.chmod(file,0o600)
    f.write(data)
print(file.resolve())
"""

def compose_stage(name,yaml):
    project=project_name(name)
    data=yaml.encode("utf-8")
    if not data.strip() or len(data)>COMPOSE_LIMIT: raise HarborError("YAML must be 1–256 KiB.")
    return shlex.join(["python3","-c",COMPOSE_STAGE,project]),data

def compose_command(name,path,action,admin=False,password=False):
    path=path_check(path)
    if not path.startswith("/") or not path.endswith("/compose.yaml"): raise HarborError("Invalid staged Compose path.")
    args=["docker","compose","--project-name",project_name(name),"--file",path]
    if action=="validate": args+=["config","--quiet"]
    elif action=="deploy": args+=["up","-d"]
    else: raise HarborError("Unknown Compose operation.")
    cmd=shlex.join(args)
    return admin_command(cmd,password) if admin else "LC_ALL=C "+cmd

def deploy_compose(pro,name,yaml,runner,admin=False,password=False):
    require_pro(pro)
    cmd,data=compose_stage(name,yaml)
    path=checked(runner(cmd,data,45,False)).strip()
    checked(runner(compose_command(name,path,"validate",admin,password),None,60,admin))
    rc,out,err=runner(compose_command(name,path,"deploy",admin,password),None,600,admin)
    return rc, f"Staged YAML: {path}\n\n"+out,err

PACKAGE_SCAN="LC_ALL=C apt list --upgradable"
PACKAGE_REFRESH="apt-get update"
PKG_RE=r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?"

def parse_packages(result):
    raw=checked(result)
    rows=[]
    for line in raw.splitlines():
        if not line.strip() or line.startswith("Listing"): continue
        m=re.fullmatch(r"([^/\s]+)/\S+\s+(\S+)\s+(\S+)(?:\s+\[upgradable from: ([^\]]+)\])?\s*",line)
        if not m or not re.fullmatch(PKG_RE,m[1]): raise HarborError("Unrecognized APT update listing.")
        name,version,arch,current=m.groups()
        rows.append((name,version,arch,current or "unknown"))
    return rows

# Inspect only native package databases, not optional tools installed on a
# different distribution. Ambiguous systems deliberately receive no commands.
PACKAGE_MANAGER_PROBE = r"""LC_ALL=C; export LC_ALL
if [ -r /var/lib/dpkg/status ] && command -v apt-get >/dev/null 2>&1 && command -v apt >/dev/null 2>&1; then echo apt; fi
if [ -d /var/lib/pacman/local ] && command -v pacman >/dev/null 2>&1; then echo pacman; fi
if [ -d /var/lib/rpm ] || [ -d /usr/lib/sysimage/rpm ]; then
    if command -v zypper >/dev/null 2>&1; then echo zypper
    elif command -v dnf5 >/dev/null 2>&1; then echo dnf5
    elif command -v dnf >/dev/null 2>&1; then echo dnf
    fi
fi
"""
PACKAGE_SCANS = {
    "apt": PACKAGE_SCAN,
    "pacman": "LC_ALL=C pacman -Qu --color never",
    "dnf": "LC_ALL=C dnf --cacheonly --quiet repoquery --upgrades --queryformat '%{name}|%{arch}|%{evr}'",
    "dnf5": "LC_ALL=C dnf5 --cacheonly --quiet repoquery --upgrades --queryformat '%{name}|%{arch}|%{evr}\\n'",
}
PACKAGE_LABELS = {"apt":"APT", "pacman":"Pacman", "dnf":"DNF", "dnf5":"DNF5"}

def detect_package_manager(runner):
    result=runner(PACKAGE_MANAGER_PROBE,None,15,False)
    raw=checked(result)
    found=raw.split()
    if not found:
        raise HarborError("No supported native package database detected. Package checks currently support APT, Pacman and DNF; other tools remain available.")
    if found==["zypper"]:
        raise HarborError("Zypper package checks are not implemented yet. Other management tools remain available.")
    if len(found)!=1 or found[0] not in PACKAGE_SCANS:
        raise HarborError("Package manager detection is ambiguous or returned unexpected output. No package operation was run.")
    return found[0]

def parse_cached_package_updates(manager,result):
    if manager=="apt":
        return parse_packages(result)
    if manager not in PACKAGE_SCANS:
        raise HarborError("Unsupported package manager.")
    rc,out,err=result
    # Pacman may return 1 for no matches. Missing sync metadata and errors
    # must not look like a successful zero-update scan.
    if manager=="pacman" and rc==1 and not out.strip() and not err.strip():
        return []
    if rc or err.strip():
        raise HarborError("Cached package query unavailable or incomplete. Review repository metadata on the server. "+(err or out or f"Exit {rc}")[:2000])
    rows=[]
    for line in out.splitlines():
        if not line.strip(): continue
        if manager=="pacman":
            match=re.fullmatch(r"([A-Za-z0-9@._+\-]+)\s+(\S+)\s+->\s+(\S+)",line.strip())
            if not match: raise HarborError("Unrecognized Pacman update listing.")
            name,current,version=match.groups()
            rows.append((name,version,"",current))
        else:
            match=re.fullmatch(r"([A-Za-z0-9_+.-]+)\|([A-Za-z0-9_]+)\|([^|\s]+)",line.strip())
            if not match: raise HarborError("Unrecognized DNF update listing.")
            name,arch,version=match.groups()
            rows.append((name,version,arch,"unknown"))
    return rows

def scan_cached_package_updates(runner):
    manager=detect_package_manager(runner)
    return manager,parse_cached_package_updates(manager,runner(PACKAGE_SCANS[manager],None,45,False))

def require_apt_manager(runner):
    if detect_package_manager(runner)!="apt":
        raise HarborError("Managed upgrades currently support APT only. No package changes were made.")

def package_command(names,preview,admin=False,password=False):
    names=list(dict.fromkeys(names))
    if not 1<=len(names)<=50 or not all(re.fullmatch(PKG_RE,n) for n in names):
        raise HarborError("Select 1–50 valid APT packages.")
    args=["apt-get","--no-remove","--only-upgrade"]
    if preview: args+=["-s"]
    else: args+=["-y"]
    args+=["install","--",*names]
    cmd=shlex.join(args)
    return admin_command(cmd,password) if admin else "LC_ALL=C "+cmd

def deploy_packages(pro,names,runner,password=False):
    require_pro(pro)
    checked(runner(package_command(names,True),None,60,False))
    return runner(package_command(names,False,True,password),None,600,True)

DIGEST_RE=r"sha256:[0-9a-f]{64}"
def valid_ref(ref):
    return isinstance(ref,str) and len(ref)<=255 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]*",ref)

def digest_status(local,remote):
    # Buildx returns index or single-manifest descriptor. A different digest
    # can be index vs platform manifest, not necessarily a changed image.
    if not isinstance(local,list): return "Unknown — no local repository digest"
    known={s.rsplit("@",1)[-1] for s in local if isinstance(s,str) and re.fullmatch(DIGEST_RE,s.rsplit("@",1)[-1])}
    if not isinstance(remote,dict): return "Unknown — registry response"
    primary=remote.get("digest",remote.get("Digest",""))
    children=remote.get("manifests",[]) or []
    if not isinstance(children,list): children=[]
    digests={x.get("digest") for x in children if isinstance(x,dict) and isinstance(x.get("digest"),str)}
    if isinstance(primary,str) and re.fullmatch(DIGEST_RE,primary): digests.add(primary)
    if known & digests: return "Registry digest matches"
    if not known or not digests: return "Unknown — no comparable digest"
    return "Digest differs — review potential update"

def manifest_descriptors(raw):
    """Normalize Docker CLI manifest inspect --verbose descriptors."""
    records=raw if isinstance(raw,list) else [raw]
    descriptors=[]
    for r in records:
        desc=r.get("Descriptor") if isinstance(r,dict) else None
        if not isinstance(desc,dict) or not isinstance(desc.get("digest"),str): continue
        if re.fullmatch(DIGEST_RE,desc["digest"]): descriptors.append({"digest":desc["digest"]})
    if not descriptors: raise HarborError("Registry did not return manifest descriptors.")
    return {"manifests":descriptors}

def check_container_updates(pro,runner,admin=False,password=False,progress=lambda *_:None):
    require_pro(pro)
    def docker(*args):
        cmd=shlex.join(["docker",*args])
        return admin_command(cmd,password) if admin else "LC_ALL=C "+cmd
    rows=parse_docker(checked(runner(docker("ps","-a","--format","{{json .}}"),None,30,admin)))
    results=[]; cache={}
    for idx,row in enumerate(rows[:30]):
        name=row["name"]; ident=row["id"]
        progress(idx+1,min(len(rows),30),name)
        try:
            if not re.fullmatch(r"[0-9a-f]{12,64}",ident): raise HarborError("Invalid container ID.")
            detail=json.loads(checked(runner(docker("inspect","--format","{{json .}}",ident),None,25,admin)))
            ref=detail["Config"]["Image"]; image=detail["Image"]
            if not valid_ref(ref) or not re.fullmatch(DIGEST_RE,image): raise HarborError("Unsupported image reference.")
            if "@" in ref or re.fullmatch(DIGEST_RE,ref):
                results.append((name,ref,"Pinned image — tag check skipped")); continue
            local=json.loads(checked(runner(docker("image","inspect","--format","{{json .RepoDigests}}",image),None,25,admin)))
            if ref not in cache:
                try:
                    cache[ref]=json.loads(checked(runner(docker("buildx","imagetools","inspect","--format","{{json .Manifest}}",ref),None,35,admin)))
                except RemoteCommandError as e:
                    if sudo_needs_password(e.result): raise
                    # Standard Docker CLI fallback: only published descriptors,
                    # never pull and never treat mismatched index digests as proof.
                    cache[ref]=manifest_descriptors(json.loads(checked(runner(docker("manifest","inspect","--verbose",ref),None,35,admin))))
            results.append((name,ref,digest_status(local,cache[ref])))
        except AuthenticationError: raise
        except RemoteCommandError as e:
            if sudo_needs_password(e.result): raise
            results.append((name,row["image"],"Unknown — "+str(e)[:240]))
        except (HarborError,ValueError,KeyError,TypeError) as e:
            results.append((name,row["image"],"Unknown — "+str(e)[:240]))
    return results,len(rows)
