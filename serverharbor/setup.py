"""Reviewed, bounded setup plans. A probe is read-only; execution is explicit."""
from dataclasses import dataclass
import json
import re
import shlex
from .core import HarborError,AuthenticationError,admin_command,parse_port,parse_docker

PROBE_COMMAND=r"""export LC_ALL=C
# VERSION_ID is optional on rolling-release distributions. Emit complete
# records even if a value is absent, without sourcing OS-release shell text.
printf 'ID=%s\n' "$(sed -n 's/^ID=//p' /etc/os-release | head -n 1)"
printf 'VERSION=%s\n' "$(sed -n 's/^VERSION_ID=//p' /etc/os-release | head -n 1)"
printf 'DOCKER='; if command -v docker >/dev/null 2>&1; then echo yes; else echo no; fi
printf 'DOCKERD='; if command -v dockerd >/dev/null 2>&1; then echo yes; else echo no; fi
printf 'SOCKET='; if [ -S /var/run/docker.sock ]; then echo yes; else echo no; fi
printf 'COMPOSE='; if docker compose version >/dev/null 2>&1; then echo yes; else echo no; fi
printf 'SYSTEMD='; if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then echo yes; else echo no; fi
printf 'APT='; if command -v apt-get >/dev/null 2>&1; then echo yes; else echo no; fi
"""
DOCKER="docker --host unix:///var/run/docker.sock"
CONTAINER_LIST=DOCKER+" ps -a --format '{{json .}}'"
VOLUME_LIST=DOCKER+" volume ls --format '{{.Name}}'"

@dataclass(frozen=True)
class Probe:
    os_id: str
    version: str
    docker: bool
    dockerd: bool
    socket: bool
    compose: bool
    systemd: bool
    apt: bool
    @property
    def fresh_ubuntu(self):
        return self.os_id=="ubuntu" and self.version=="24.04" and self.apt and self.systemd and not (self.docker or self.dockerd or self.socket)

def parse_probe(raw):
    values={}
    for line in raw.splitlines():
        key,sep,value=line.partition("=")
        if sep and key in ("ID","VERSION","DOCKER","DOCKERD","SOCKET","COMPOSE","SYSTEMD","APT"):
            values[key]=value.strip().strip('"')
    expected=("ID","VERSION","DOCKER","DOCKERD","SOCKET","COMPOSE","SYSTEMD","APT")
    if any(k not in values for k in expected) or not values["ID"] or any(values[k] not in {"yes","no"} for k in expected[2:]):
        raise HarborError("Incomplete server setup probe; verify the SSH account and Linux utilities.")
    return Probe(values["ID"],values["VERSION"],*(values[k]=="yes" for k in expected[2:]))

@dataclass(frozen=True)
class Step:
    title: str
    command: str
    timeout: int=120
    guard: str=""
@dataclass(frozen=True)
class Plan:
    kind: str
    title: str
    summary: str
    steps: tuple[Step,...]
    requires_admin: bool
    next_steps: str=""
    name: str=""
    volume: str=""
    @property
    def preview(self):
        return "\n\n".join(f"{i+1}. {s.title}\n{s.command}" for i,s in enumerate(self.steps))
@dataclass(frozen=True)
class SetupReport:
    success: bool
    completed: int
    text: str

def docker_install_plan(probe):
    if not probe.fresh_ubuntu:
        raise HarborError("Automatic installation is limited to fresh Ubuntu 24.04 systemd servers with apt. Existing Docker installations are not replaced.")
    return Plan("docker","Install Docker + Compose",
        "Uses the server's existing Ubuntu package repositories. Installs docker.io and docker-compose-v2, then enables Docker. No third-party repository, user group or sudo policy is changed. Package installation can start services.",
        (Step("Refresh package catalog","apt-get update",600),
         Step("Install distro Docker and Compose packages","env DEBIAN_FRONTEND=noninteractive apt-get -y --no-remove install docker.io docker-compose-v2",900),
         Step("Enable and start Docker","systemctl enable --now docker",120),
         Step("Verify installed Docker",DOCKER+" version",60),
         Step("Verify Compose","docker compose version",30)),True,
        "Open Containers or Setup → Check server. This installs distribution packages, not Docker Inc.'s separate apt repository.")

def name_check(name):
    name=name.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}",name):
        raise HarborError("Use 1–63 letters, digits, periods, underscores or hyphens for the name.")
    return name

def image_check(image):
    image=image.strip()
    # Deliberately conservative reference grammar: separate tag or digest, never flags or shell input.
    if not image or len(image)>200 or image.startswith("-") or not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*(?::[A-Za-z0-9_.-]+|@sha256:[a-f0-9]{64})?",image):
        raise HarborError("Enter a valid image reference, e.g. nginx:stable-alpine or registry.example/app:1.2.")
    return image

def publish_arg(port,target,network):
    port=parse_port(port); target=parse_port(target)
    return f"{'0.0.0.0' if network else '127.0.0.1'}:{port}:{target}"

def portainer_plan(port=9443,network=False):
    port=parse_port(port if str(port).strip() else 9443)
    publication=publish_arg(port,9443,network)
    address="all IPv4 interfaces" if network else "server loopback only"
    args=["docker","--host","unix:///var/run/docker.sock","run","-d","--name","portainer",
          "--restart","unless-stopped","--publish",publication,"--volume","/var/run/docker.sock:/var/run/docker.sock",
          "--volume","portainer_data:/data","portainer/portainer-ce:lts"]
    return Plan("portainer","Deploy Portainer CE",
        "Deploys the Portainer CE LTS image using the standard local Docker socket and a named volume. Docker socket access gives Portainer administrator-equivalent control of the Docker host. Protect its login and restrict reachability. No Edge Agent or legacy HTTP port is exposed. HTTPS binds to "+address+". No existing Portainer container or data volume is overwritten.",
        (Step("Check for existing Portainer containers",CONTAINER_LIST,45,"portainer"),
         Step("Check that the data volume is not already present",VOLUME_LIST,45,"volume"),
         Step("Create and start Portainer",shlex.join(args),600),
         Step("Verify container status",DOCKER+" ps -a --filter name=^/portainer$ --format '{{json .}}'",45,"running")),
        False,
        f"HTTPS on port {port}. "+("Use the server's trusted LAN address; do not expose this port to the internet. A Docker published port can bypass ordinary host firewall rules." if network else f"Loopback-only: use an SSH tunnel to server TCP {port}, then visit https://localhost:{port}.")+
        " Portainer uses an initial self-signed certificate; verify the server, set up a strong admin login promptly, and arrange trusted TLS before routine network use.",
        "portainer","portainer_data")

def container_plan(name,image,host_port="",container_port="",network=False):
    name=name_check(name); image=image_check(image)
    args=["docker","--host","unix:///var/run/docker.sock","run","-d","--name",name,"--restart","unless-stopped"]
    if bool(str(host_port).strip())!=bool(str(container_port).strip()):
        raise HarborError("Enter both host and container port, or leave both blank.")
    if str(host_port).strip():
        args.extend(["--publish",publish_arg(host_port,container_port,network)])
    args.append(image)
    return Plan("container","Deploy "+name,
        "Creates a new container from the specified image; choose a trusted image. No privileged mode, host filesystem mounts, or replacement of an existing container. Published ports default to loopback; network exposure requires explicit selection.",
        (Step("Check for an existing container name",CONTAINER_LIST,45,"container"),
         Step("Pull if needed and start container",shlex.join(args),600),
         Step("Verify containers",CONTAINER_LIST,45,"running")),False,
        "Review the Containers tab and the new container's logs. If a port was published on loopback, use an SSH tunnel.",name)

def volume_plan(name):
    name=name_check(name)
    return Plan("volume","Create volume "+name,
        "Creates a named Docker data volume. An existing volume with this name is not modified.",
        (Step("Check existing volume names",VOLUME_LIST,45,"volume"),
         Step("Create volume",shlex.join(["docker","--host","unix:///var/run/docker.sock","volume","create",name]),60)),
        False,"This volume is available for future container deployments.",volume=name)

def setup_command(step,admin=False,password=False):
    return admin_command(step.command,password) if admin else step.command

def guard_step(plan,step,output):
    if step.guard in ("portainer","container"):
        rows=parse_docker(output)
        for row in rows:
            if row["name"].lstrip("/")==plan.name or (step.guard=="portainer" and re.search(r"(^|/)portainer/portainer-(ce|ee)(:|@|$)",row["image"])):
                raise HarborError("An existing container matches this deployment. Nothing was replaced.")
    elif step.guard=="running":
        rows=parse_docker(output)
        if not any(row["name"].lstrip("/")==plan.name and row["state"]=="running" for row in rows):
            raise HarborError("The container was not confirmed running. Inspect container status and logs; no cleanup was attempted.")
    elif step.guard=="volume" and plan.volume in {x.strip() for x in output.splitlines()}:
        raise HarborError("The named volume already exists. Automatic setup will not reuse or overwrite it.")

def execute_plan(plan,runner,progress=lambda *_:None):
    """Run each explicitly approved step once, stop at first failure, report partial state."""
    log=[]; completed=0
    for i,step in enumerate(plan.steps,1):
        progress(i,len(plan.steps),step.title)
        log.append(f"[{i}/{len(plan.steps)}] {step.title}\n{step.command}")
        try:
            rc,out,err=runner(step)
            if out.strip(): log.append(out.strip()[-8000:])
            if err.strip(): log.append("STDERR:\n"+err.strip()[-8000:])
            log.append(f"Exit status: {rc}")
            if rc!=0:
                return SetupReport(False,completed,"\n".join(log)+"\n\nStopped at the first failure. Earlier changes may remain. No commands were automatically repeated.")
            guard_step(plan,step,out)
            completed+=1
        except AuthenticationError:
            log.append("SSH authentication was rejected.")
            return SetupReport(False,completed,"\n".join(log)+"\n\nStopped; reconnect and review server state before retrying.")
        except HarborError as exc:
            log.append(str(exc))
            return SetupReport(False,completed,"\n".join(log)+"\n\nStopped. Review the server state before retrying.")
    return SetupReport(True,completed,"\n".join(log)+"\n\n"+plan.next_steps)
