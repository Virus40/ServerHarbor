"""Local storage, SSH transport and Linux metric parsing; no GUI dependency."""
from __future__ import annotations
import base64
import csv
import hashlib
import ipaddress
import json
import os
import re
import selectors
import shlex
import errno
import stat
import threading
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

class HarborError(Exception):
    pass

class AuthenticationError(HarborError):
    pass

def parse_port(value=None):
    if value is None or (isinstance(value,str) and not value.strip()):
        return 22
    if isinstance(value,bool) or not re.fullmatch(r"[0-9]{1,5}",str(value).strip()):
        raise HarborError("SSH port must be a whole number.")
    port=int(value)
    if not 1<=port<=65535: raise HarborError("SSH port must be between 1 and 65535.")
    return port

def parse_connection(value, advanced_port=None):
    """Parse a destination or simple SSH command; never execute pasted text."""
    try: tokens=shlex.split(value)
    except ValueError as exc: raise HarborError("Check the SSH address formatting.") from exc
    explicit=None
    if tokens and tokens[0]=="ssh":
        tokens=tokens[1:]
        if tokens and tokens[0]=="-p":
            if len(tokens)<2 or not tokens[1].strip(): raise HarborError("Provide a port after -p.")
            explicit=parse_port(tokens[1]); tokens=tokens[2:]
        elif tokens and re.fullmatch(r"-p[0-9]+",tokens[0]):
            explicit=parse_port(tokens[0][2:]); tokens=tokens[1:]
    if len(tokens)!=1 or tokens[0].count("@")!=1:
        raise HarborError("Enter username@server, or paste a simple SSH command. Other SSH options and remote commands are not supported here.")
    user,host=tokens[0].split("@")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}",user):
        raise HarborError("Enter a valid SSH username before @.")
    address_port=None
    if host.startswith("["):
        match=re.fullmatch(r"\[([^\]]+)\](?::([0-9]+))?",host)
        if not match: raise HarborError("Invalid bracketed IPv6 address.")
        host=match.group(1)
        if match.group(2): address_port=parse_port(match.group(2))
    elif host.count(":")==1:
        host,port=host.rsplit(":",1)
        if not port: raise HarborError("An explicitly entered port cannot be empty.")
        address_port=parse_port(port)
    extra=parse_port(advanced_port) if advanced_port is not None and str(advanced_port).strip() else None
    ports=[p for p in (explicit,address_port,extra) if p is not None]
    if len(set(ports))>1: raise HarborError("Conflicting SSH ports. Enter the custom port only once.")
    return validate_host(host),user,ports[0] if ports else 22

def validate_host(host: str) -> str:
    host = host.strip()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host):
        raise HarborError("Enter a hostname or IPv4/IPv6 address (without ssh://).")
    if any(not x or len(x)>63 or x.startswith("-") or x.endswith("-") for x in host.split(".")):
        raise HarborError("Invalid hostname.")
    return host.lower()

@dataclass(frozen=True)
class Server:
    id: str
    name: str
    host: str
    user: str
    port: int = 22
    auto_connect: bool = True

    @classmethod
    def new(cls, name, host, user, port=None):
        name, user = name.strip(), user.strip()
        if not name or len(name)>80 or any(ord(c)<32 for c in name):
            raise HarborError("Enter a server name (1–80 characters).")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", user):
            raise HarborError("Enter a valid SSH username.")
        return cls(uuid.uuid4().hex, name, validate_host(host), user, parse_port(port))

    @classmethod
    def from_connection(cls, name, connection, advanced_port=None, previous=None, auto_connect=None):
        host,user,port=parse_connection(connection,advanced_port)
        profile=cls.new(name.strip() or host,host,user,port)
        auto=previous.auto_connect if auto_connect is None and previous else True if auto_connect is None else auto_connect
        if not isinstance(auto,bool): raise HarborError("Invalid automatic connection setting.")
        profile=cls(profile.id,profile.name,host,user,port,auto)
        # Preserve pinned host keys and history only when the endpoint is unchanged.
        if previous and (previous.host,previous.port)==(host,port):
            profile=cls(previous.id,profile.name,host,user,port,auto)
        return profile

    @property
    def destination(self):
        return f"{self.user}@{self.host}" if self.port==22 else f"{self.user}@{'['+self.host+']' if ':' in self.host else self.host}:{self.port}"

    @property
    def terminal_command(self):
        return "ssh "+(f"-p {self.port} " if self.port!=22 else "")+f"{self.user}@{self.host}"

def atomic_text(path: Path, value: str):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".harbor-")
    try:
        with os.fdopen(fd,"w", encoding="utf-8") as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp,path)
    finally:
        if os.path.exists(temp): os.unlink(temp)

class Store:
    def __init__(self, root=None):
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home()/".local/share"))
        self.root = Path(root) if root is not None else base/"serverharbor"
        self.root.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.profiles = self.root/"servers.json"

    def load(self):
        if not self.profiles.exists(): return []
        try:
            rows = json.loads(self.profiles.read_text())
            if not isinstance(rows,list): raise ValueError()
            result=[]
            for row in rows:
                p = Server(**row)
                if not re.fullmatch(r"[0-9a-f]{32}",p.id): raise ValueError()
                clean=Server.new(p.name,p.host,p.user,p.port)
                if not isinstance(p.auto_connect,bool): raise ValueError()
                disabled=(self.root/"autoconnect-disabled"/p.id).is_file()
                result.append(Server(p.id,clean.name,clean.host,clean.user,clean.port,p.auto_connect and not disabled))
            if len({p.id for p in result})!=len(result): raise ValueError()
            return result
        except (ValueError,TypeError,KeyError,HarborError,OSError) as exc:
            raise HarborError("Cannot read saved profiles. Original file preserved.") from exc

    def save(self, servers):
        # Preserve the old five-field profile JSON so v0.1.x can still read it.
        for server in servers:
            marker=self.root/"autoconnect-disabled"/server.id
            if server.auto_connect: marker.unlink(missing_ok=True)
            else: atomic_text(marker,"disabled\n")
        rows=[{k:v for k,v in asdict(s).items() if k!="auto_connect"} for s in servers]
        atomic_text(self.profiles,json.dumps(rows,indent=2)+"\n")

    def upsert(self,profile,previous=None,limit=2):
        rows=self.load()
        if previous is None:
            if limit is not None and len(rows)>=limit:
                raise HarborError("Free edition supports two server profiles. Remove a profile or use Pro.")
            rows.append(profile)
        else:
            if not any(row.id==previous.id for row in rows):
                raise HarborError("That profile no longer exists. Reload the server list.")
            rows=[profile if row.id==previous.id else row for row in rows]
        self.save(rows)
        return rows

    def delete(self,server):
        # Persist before changing the GUI. Reload from disk to avoid stale rows
        # resurrecting when the next profile is added.
        rows=[row for row in self.load() if row.id!=server.id]
        self.save(rows)
        return rows

    def purge(self,server):
        (self.root/"autoconnect-disabled"/server.id).unlink(missing_ok=True)
        self.set_remembered(server,False)
        self.forget(server)
        (self.root/"history"/(server.id+".json")).unlink(missing_ok=True)
        (self.root/"dashboard-layouts"/(server.id+".json")).unlink(missing_ok=True)
        (self.root/"harborguard"/(server.id+".json")).unlink(missing_ok=True)
        (self.root/"time-machine"/(server.id+".json")).unlink(missing_ok=True)
        (self.root/"intelligent-recovery"/(server.id+".json")).unlink(missing_ok=True)
        folder=self.root/"migration"/server.id
        if folder.is_dir() and not folder.is_symlink():
            for record in folder.glob("*.json"):
                if re.fullmatch(r"[0-9a-f]{32}",record.stem): record.unlink(missing_ok=True)
            if not any(folder.iterdir()): folder.rmdir()

    def last_selected(self):
        try:
            value=(self.root/"last-selected").read_text().strip()
            return value if re.fullmatch(r"[0-9a-f]{32}",value) else None
        except OSError: return None

    def set_last_selected(self,server):
        path=self.root/"last-selected"
        if server is None: path.unlink(missing_ok=True)
        else: atomic_text(path,server.id+"\n")

    def remembered(self,server):
        try: return (self.root/"remembered"/server.id).read_text().strip()==server.destination
        except OSError: return False

    def set_remembered(self,server,enabled):
        path=self.root/"remembered"/server.id
        if enabled: atomic_text(path,server.destination+"\n")
        else: path.unlink(missing_ok=True)

    def known_hosts(self, server): return self.root/"known-hosts"/server.id
    def trusted(self, server): return self.known_hosts(server).is_file()
    def trust(self, server, candidate):
        if self.trusted(server): raise HarborError("A key is already pinned for this server.")
        expected_host = server.host if server.port==22 else f"[{server.host}]:{server.port}"
        fields=candidate.line.split()
        if len(fields)!=3 or fields[0]!=expected_host or key_fingerprint(fields[2])!=candidate.fingerprint:
            raise HarborError("Invalid host key.")
        atomic_text(self.known_hosts(server),candidate.line+"\n")
    def forget(self, server):
        self.known_hosts(server).unlink(missing_ok=True)
    def history(self, server):
        p=self.root/"history"/(server.id+".json")
        if not p.exists(): return []
        try:
            result=json.loads(p.read_text())
            if not isinstance(result,list): raise ValueError()
            return result
        except (OSError,ValueError) as exc: raise HarborError("Could not load monitoring history.") from exc
    def record(self, server, snapshot):
        rows=self.history(server)
        rows.append({"time":int(time.time()),"cpu":snapshot.cpu,"memory":snapshot.memory,
                     "disk":snapshot.root_disk,"load":snapshot.load})
        atomic_text(self.root/"history"/(server.id+".json"),json.dumps(rows[-1000:]))
    def export_history(self, server, output):
        rows=self.history(server)
        with open(output,"w",newline="",encoding="utf-8") as stream:
            w=csv.DictWriter(stream,fieldnames=["time","cpu","memory","disk","load"])
            w.writeheader()
            w.writerows(rows)

@dataclass(frozen=True)
class KeyCandidate:
    line: str
    fingerprint: str
    algorithm: str

def key_fingerprint(encoded):
    try: raw=base64.b64decode(encoded,validate=True)
    except (ValueError,TypeError) as exc: raise HarborError("Invalid SSH key.") from exc
    if len(raw)<8: raise HarborError("Incomplete SSH key.")
    return "SHA256:"+base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")

def ssh_args(server, known_hosts, password=False):
    # OpenSSH parses -o as config syntax. Quote the filename and disallow line breaks;
    # double percent signs prevent expansion of OpenSSH path tokens.
    path=str(known_hosts)
    if any(c in path for c in "\n\r\x00"): raise HarborError("Invalid known-hosts path.")
    config_path='"'+path.replace("%","%%").replace("\\","\\\\").replace('"','\\"')+'"'
    auth=(["-o","BatchMode=no","-o","PreferredAuthentications=password",
           "-o","PasswordAuthentication=yes","-o","PubkeyAuthentication=no",
           "-o","NumberOfPasswordPrompts=1"] if password else
          ["-o","BatchMode=yes","-o","PreferredAuthentications=publickey","-o","PasswordAuthentication=no"])
    return ["ssh","-F","/dev/null","-T","-p",str(server.port),
            "-o","ConnectTimeout=8","-o","ConnectionAttempts=1",
            "-o","ServerAliveInterval=5","-o","ServerAliveCountMax=2",
            "-o","StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={config_path}",
            "-o","GlobalKnownHostsFile=/dev/null","-o","UpdateHostKeys=no",
            "-o","CheckHostIP=no","-o","ForwardAgent=no","-o","ClearAllForwardings=yes",
            "-o","KbdInteractiveAuthentication=no","-o","LogLevel=ERROR",
            *auth,"--",f"{server.user}@{server.host}"]

def capture(argv, timeout=25, max_bytes=8*1024*1024, env=None, input_bytes=None):
    """Capture bounded SSH output and terminate timed-out or excessively noisy jobs."""
    try:
        if input_bytes is not None and len(input_bytes)>4*1024*1024: raise HarborError("Input exceeds the 4 MiB pipe limit.")
        p=subprocess.Popen(argv,stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
    except FileNotFoundError as exc: raise HarborError(f"{argv[0]} is unavailable.") from exc
    deadline=time.monotonic()+timeout
    buffers=[bytearray(),bytearray()]
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ,0)
            sel.register(p.stderr,selectors.EVENT_READ,1)
            offset=0
            if input_bytes:
                os.set_blocking(p.stdin.fileno(),False)
                sel.register(p.stdin,selectors.EVENT_WRITE,2)
            elif p.stdin is not None:
                p.stdin.close()
            while sel.get_map():
                left=deadline-time.monotonic()
                if left<=0: raise HarborError("The operation timed out.")
                for key,_ in sel.select(left):
                    if key.data==2:
                        try: offset+=os.write(p.stdin.fileno(),input_bytes[offset:offset+65536])
                        except BlockingIOError: continue
                        except BrokenPipeError: offset=len(input_bytes)
                        if offset>=len(input_bytes):
                            sel.unregister(p.stdin); p.stdin.close()
                        continue
                    chunk=os.read(key.fileobj.fileno(),65536)
                    if not chunk:
                        sel.unregister(key.fileobj); continue
                    buffers[key.data].extend(chunk)
                    if sum(map(len,buffers))>max_bytes:
                        raise HarborError("Remote output exceeded the 8 MiB safety limit.")
        try: code=p.wait(timeout=max(0.01,deadline-time.monotonic()))
        except subprocess.TimeoutExpired as exc: raise HarborError("The operation timed out.") from exc
        return code,*(b.decode("utf-8",errors="replace") for b in buffers)
    finally:
        if p.poll() is None: p.kill()
        p.wait()
        p.stdout.close(); p.stderr.close()
        if p.stdin is not None and not p.stdin.closed: p.stdin.close()

def scan_key(server):
    if not shutil.which("ssh-keyscan"): raise HarborError("OpenSSH ssh-keyscan is missing.")
    rc,out,err=capture(["ssh-keyscan","-T","6","-p",str(server.port),"-t","ed25519,ecdsa,rsa",server.host],15)
    prefix=server.host if server.port==22 else f"[{server.host}]:{server.port}"
    allowed={"ssh-ed25519":0,"ecdsa-sha2-nistp256":1,"ecdsa-sha2-nistp384":2,
             "ecdsa-sha2-nistp521":3,"ssh-rsa":4}
    candidates=[]
    for line in out.splitlines():
        fields=line.split()
        if len(fields)==3 and fields[1] in allowed:
            candidates.append(KeyCandidate(f"{prefix} {fields[1]} {fields[2]}",key_fingerprint(fields[2]),fields[1]))
    if not candidates:
        detail=err.strip()[:600]
        raise HarborError(f"No SSH host key returned by {server.destination} (port {server.port}). "
                          f"Check that the address is exactly the one that works in your terminal.\n\n"
                          f"Try: {server.terminal_command}\n"
                          f"To check the terminal's SSH settings: {server.terminal_command.replace('ssh ','ssh -G ',1)}"
                          +(f"\n\nOpenSSH: {detail}" if detail else ""))
    return min(candidates,key=lambda k: allowed[k.algorithm])

class PasswordChannel:
    """One invocation, private kernel pipe, no secret in argv, env or files."""
    def __init__(self,password):
        self.secret=password.encode("utf-8")
        if not self.secret or len(self.secret)>4096 or any(c in self.secret for c in (b"\n",b"\r",b"\x00")):
            raise HarborError("Enter a nonempty SSH password (no line breaks).")
        self.stop=threading.Event()
        self.temp=None; self.path=None; self.thread=None

    def __enter__(self):
        try:
            self.temp=tempfile.TemporaryDirectory(prefix="sh-ask-",dir="/tmp")
            self.path=str(Path(self.temp.name)/"p")
            os.mkfifo(self.path,0o600)
            helper=Path(__file__).with_name("askpass.py").resolve()
            if not os.access(helper,os.X_OK): raise HarborError("SSH password helper is missing or not executable.")
            self.thread=threading.Thread(target=self._serve,daemon=True)
            self.thread.start()
            env=dict(os.environ,SSH_ASKPASS=str(helper),SSH_ASKPASS_REQUIRE="force",
                     SERVERHARBOR_ASKPASS_FIFO=self.path,LC_ALL="C")
            env.pop("SSH_ASKPASS_PROMPT",None)
            return env
        except Exception:
            self.__exit__(None,None,None); raise

    def _serve(self):
        # The FIFO directory is mode 0700 and FIFO mode 0600; no password bytes
        # are stored on disk. Nonblocking open means cancellation cannot hang.
        while not self.stop.is_set():
            try:
                fd=os.open(self.path,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
            except OSError as e:
                if e.errno==errno.ENXIO:
                    self.stop.wait(.025); continue
                return
            try:
                if not stat.S_ISFIFO(os.fstat(fd).st_mode): return
                os.write(fd,self.secret) # <= Linux PIPE_BUF (4096), atomic write
            except OSError:
                return
            finally:
                os.close(fd)
            return

    def __exit__(self,*_):
        self.stop.set()
        if self.thread: self.thread.join(timeout=2)
        if self.temp: self.temp.cleanup()
        self.secret=b""

def run_remote(server,store,command,timeout=30,password=None,sudo_password=None,input_bytes=None):
    if not store.trusted(server): raise HarborError("Verify and pin this server's host key first.")
    args=ssh_args(server,store.known_hosts(server),password is not None)+[command]
    kwargs={"input_bytes":input_bytes} if input_bytes is not None else {}
    if sudo_password is not None:
        if input_bytes is not None: raise HarborError("Cannot combine file data and administrator authorization.")
        if not is_admin_password_command(command):
            raise HarborError("Administrator passwords are only accepted by approved sudo commands.")
        data=sudo_password.encode("utf-8")
        if not data or len(data)>4095 or any(c in data for c in (b"\n",b"\r",b"\x00")):
            raise HarborError("Enter a valid administrator password (no line breaks).")
        kwargs["input_bytes"]=data+b"\n"
    if password is not None:
        with PasswordChannel(password) as env:
            code,out,err=capture(args,timeout,env=env,**kwargs)
    else:
        code,out,err=capture(args,timeout,env=dict(os.environ,LC_ALL="C"),**kwargs)
    # Never show an echoed administrator secret in response text.
    if sudo_password:
        out=out.replace(sudo_password,"[redacted]"); err=err.replace(sudo_password,"[redacted]")
    if code==255:
        if re.search(r"Permission denied \([a-zA-Z0-9, -]+\)\.\s*$",err):
            raise AuthenticationError("SSH authentication was rejected. Check the username and your server login method.")
        raise HarborError(err.strip()[:4000] or "SSH connection failed. Check host, pinned key and SSH agent.")
    return code,out,err

METRIC_COMMAND = r"""export LC_ALL=C
printf '@@HOST\n'; hostname
printf '@@OS\n'; if [ -r /etc/os-release ]; then sed -n 's/^PRETTY_NAME=//p' /etc/os-release | head -n 1; else uname -s; fi
printf '@@KERNEL\n'; uname -r
printf '@@CPU1\n'; head -n 1 /proc/stat
sleep 1
printf '@@CPU2\n'; head -n 1 /proc/stat
printf '@@MEM\n'; cat /proc/meminfo
printf '@@UPTIME\n'; cat /proc/uptime
printf '@@LOAD\n'; cat /proc/loadavg
printf '@@DISK\n'; df -P -k -x tmpfs -x devtmpfs -x squashfs
printf '@@END\n'
"""
@dataclass(frozen=True)
class Disk:
    device: str
    total_kib: int
    used_kib: int
    available_kib: int
    percent: int
    mount: str

@dataclass(frozen=True)
class Snapshot:
    host: str
    os: str
    kernel: str
    cpu: float
    memory: float
    memory_used_kib: int
    memory_total_kib: int
    uptime: float
    load: str
    disks: tuple[Disk,...]
    @property
    def root_disk(self):
        return next((d.percent for d in self.disks if d.mount=="/"),None)

def parse_metrics(raw):
    blocks={}
    current=None
    for line in raw.splitlines():
        if line.startswith("@@"):
            current=line[2:]
            blocks[current]=[]
        elif current is not None:
            blocks[current].append(line)
    def first(name): return blocks[name][0]
    try:
        if "END" not in blocks: raise ValueError("missing end marker")
        a=[int(x) for x in first("CPU1").split()[1:9]]
        b=[int(x) for x in first("CPU2").split()[1:9]]
        total=sum(b)-sum(a)
        idle=(b[3]+b[4])-(a[3]+a[4])
        if len(a)<8 or len(b)<8 or total<=0 or not 0<=idle<=total: raise ValueError("invalid CPU counters")
        cpu=100*(total-idle)/total
        mem={}
        for line in blocks["MEM"]:
            key,_,value=line.partition(":")
            if value.strip(): mem[key]=int(value.split()[0])
        mt,ma=mem["MemTotal"],mem["MemAvailable"]
        if mt<=0 or not 0<=ma<=mt: raise ValueError("invalid memory")
        disks=[]
        for line in blocks["DISK"][1:]:
            parts=line.split(maxsplit=5)
            if len(parts)!=6: continue
            dev,total,used,avail,pct,mount=parts
            try: disks.append(Disk(dev,int(total),int(used),int(avail),int(pct.rstrip("%")),mount))
            except ValueError: continue
        return Snapshot(first("HOST"),first("OS").strip('"'),first("KERNEL"),cpu,100*(mt-ma)/mt,
                        mt-ma,mt,float(first("UPTIME").split()[0])," / ".join(first("LOAD").split()[:3]),tuple(disks))
    except (KeyError, IndexError, ValueError) as exc:
        raise HarborError("Incomplete or invalid Linux metrics. Verify /proc and standard Linux utilities.") from exc

# Fixed, non-interactive inventory commands. The optional sudo mode uses
# existing server-side authorization only; it never changes remote permissions.
SERVICES_COMMAND = "LC_ALL=C systemctl list-units --type=service --all --no-pager --no-legend --plain"
DOCKER_COMMAND = "LC_ALL=C docker ps -a --format '{{json .}}'"

def inventory_command(kind, elevated=False, password=False):
    commands={"services":SERVICES_COMMAND,"containers":DOCKER_COMMAND}
    if kind not in commands: raise HarborError("Unknown inventory type.")
    command=commands[kind]
    return admin_command(command.removeprefix("LC_ALL=C "),password) if elevated else command

def elevated_action(kind,action,identifier,password=False):
    # Only allow validated service/container operations, not arbitrary commands.
    if kind=="services": command=service_command(action,identifier)
    elif kind=="containers": command=docker_command(action,identifier)
    else: raise HarborError("Unknown administrator action type.")
    return admin_command(command,password)

ADMIN_VALIDATE_PREFIX="LC_ALL=C sudo -S -p '' -v && LC_ALL=C sudo -n -- "
ADMIN_VALIDATE_SUFFIX=' </dev/null; rc=$?; exit "$rc"'

def admin_command(command,password=False):
    if any(c in command for c in "\r\n\x00"): raise HarborError("Invalid administrative command.")
    if not password: return "LC_ALL=C sudo -n -- "+command
    # Validate in a dedicated shell, then run the allowlisted command with
    # stdin closed. The shell remains alive for both sudo invocations so normal
    # non-TTY parent-PID timestamps match. A stricter policy fails closed.
    return shlex.join(["sh","-c",ADMIN_VALIDATE_PREFIX+command+ADMIN_VALIDATE_SUFFIX])

def is_admin_password_command(command):
    try: args=shlex.split(command)
    except ValueError: return False
    return len(args)==3 and args[:2]==["sh","-c"] and args[2].startswith(ADMIN_VALIDATE_PREFIX) and args[2].endswith(ADMIN_VALIDATE_SUFFIX) and not any(c in command for c in "\r\n\x00")

def sudo_needs_password(result):
    rc,out,err=result
    text=(err+"\n"+out).lower()
    return rc!=0 and any(s in text for s in ("a password is required","a terminal is required","no password was provided","incorrect password attempt","sorry, try again","authentication failure","no tty"))

@dataclass(frozen=True)
class InventoryFailure:
    title: str
    guidance: str
    details: str
    offer_sudo: bool

def inventory_failure(kind, result, elevated=False, parse_error=None, password=False):
    rc,out,err=result
    tool="systemctl" if kind=="services" else "Docker"
    text=(err+"\n"+out).lower()
    permission=any(x in text for x in ("permission denied","access denied","access is denied","not authorized","authentication is required","operation not permitted"))
    offer=False
    if parse_error:
        title=f"{tool} returned an unexpected response"
        guide="The SSH connection is working, but the response could not be parsed. Copy the details below for troubleshooting."
    elif elevated and (sudo_needs_password(result) or "not allowed to execute" in text or "not in the sudoers" in text):
        title="Administrator authorization required"
        guide="The server requires administrator authorization. If authorized, select Enter sudo password to retry. Password mode validates sudo, then runs the command with stdin closed. Policies that prohibit non-interactive authorization reuse may still reject it. No sudo policy is changed."
    elif rc==127 or "command not found" in text or "not found" in text and "sudo:" in text:
        title=f"{tool} is unavailable"
        guide=f"Verify that {tool} is installed and available in the remote non-interactive SSH shell's PATH."
    elif kind=="services" and any(x in text for x in ("failed to connect to bus","system has not been booted with systemd","failed to get d-bus","failed to connect to system bus")):
        title="System service manager is unavailable"
        guide="The remote systemd manager or its D-Bus socket could not be reached. Check that the selected host is a systemd server rather than a container or restricted shell."
        offer=permission and not elevated
    elif permission:
        title=f"{tool} access denied"
        guide=("Your SSH login succeeded, but the remote account lacks permission for this command. "
               "If your account is already authorized for administrator access, you may explicitly retry with non-interactive sudo.")
        offer=not elevated
    elif kind=="containers" and any(x in text for x in ("cannot connect to the docker daemon","is the docker daemon running","connection refused","error during connect")):
        title="Docker daemon is unreachable"
        guide="Check Docker's service status and whether the selected SSH account can access its configured Docker socket."
    else:
        title=f"{tool} command failed"
        guide="SSH returned a nonzero command exit status. Copy the exact response and check the command in your normal SSH terminal."
    pieces=[f"Command: {inventory_command(kind,elevated,password)}",f"Exit status: {rc}"]
    if parse_error: pieces.append(f"Parser: {parse_error}")
    if err.strip(): pieces.append("Standard error:\n"+err.strip()[:9000])
    if out.strip(): pieces.append("Standard output:\n"+out.strip()[:9000])
    if not err.strip() and not out.strip(): pieces.append("No output returned by the command.")
    return InventoryFailure(title,guide,"\n\n".join(pieces),offer)

def parse_services(raw):
    result=[]
    for line in raw.splitlines():
        text=line.strip()
        if text.startswith("●"): text=text[1:].lstrip()
        p=text.split(maxsplit=4)
        if len(p)>=4 and p[0].endswith(".service"):
            result.append({"name":p[0],"load":p[1],"active":p[2],"sub":p[3],"description":p[4] if len(p)>4 else ""})
    return result

def parse_docker(raw):
    result=[]
    for line in raw.splitlines():
        if not line.strip(): continue
        try:
            d=json.loads(line)
            result.append({"id":str(d["ID"]),"name":str(d["Names"]),"image":str(d["Image"]),
                           "state":str(d.get("State","")),"status":str(d["Status"]),"ports":str(d.get("Ports",""))})
        except (ValueError,KeyError,TypeError) as exc: raise HarborError("Unexpected Docker output.") from exc
    return result

def service_command(action,name):
    if action not in {"start","stop","restart","status","logs"} or name.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.:@\\-]+\.service",name):
        raise HarborError("Invalid service action or name.")
    import shlex
    if action=="logs": return "journalctl --no-pager -n 150 -u "+shlex.quote(name)
    return "systemctl "+action+" --no-pager --no-ask-password -- "+shlex.quote(name)

def docker_command(action,container):
    if action not in {"start","stop","restart","logs"} or not re.fullmatch(r"[a-fA-F0-9]{12,64}",container):
        raise HarborError("Invalid container action or ID.")
    if action=="logs": return "docker logs --tail 150 "+container+" 2>&1"
    return "docker "+action+" "+container
