import json
import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from serverharbor.core import (Server,Store,HarborError,KeyCandidate,key_fingerprint,capture,
    inventory_command,elevated_action,sudo_needs_password,run_remote)
from serverharbor.credentials import Keyring
from serverharbor.setup import (Probe,parse_probe,PROBE_COMMAND,portainer_plan,container_plan,
    docker_install_plan,volume_plan,execute_plan,setup_command)

KEY="dGVzdC1rZXktYmxvYg=="
DUMMY="test-only admin secret"

def probe(**change):
    defaults=dict(os_id="ubuntu",version="24.04",docker=False,dockerd=False,socket=False,compose=False,systemd=True,apt=True)
    defaults.update(change); return Probe(**defaults)

def row(name,image="example/image",state="running"):
    return json.dumps({"ID":"123456789abc","Names":name,"Image":image,"Status":"Up" if state=="running" else "Exited","State":state,"Ports":""})

class SetupTests(unittest.TestCase):
    def test_real_local_readonly_probe(self):
        code,out,err=capture(["sh","-c",PROBE_COMMAND])
        self.assertEqual(code,0,err); self.assertIsInstance(parse_probe(out),Probe)
    def test_rolling_release_without_version_id(self):
        with tempfile.TemporaryDirectory() as d:
            os_release=Path(d)/"os-release"
            os_release.write_text('NAME="CachyOS"\nID=cachyos\n')
            command=PROBE_COMMAND.replace("/etc/os-release",shlex.quote(str(os_release)))
            code,out,err=capture(["sh","-c",command])
            self.assertEqual(code,0,err)
            p=parse_probe(out)
            self.assertEqual((p.os_id,p.version),("cachyos",""))
            self.assertFalse(p.fresh_ubuntu)
            self.assertIn("VERSION=\nDOCKER=",out)
    def test_missing_distro_id_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            os_release=Path(d)/"os-release"
            os_release.write_text('VERSION_ID=24.04\n')
            code,out,err=capture(["sh","-c",PROBE_COMMAND.replace("/etc/os-release",shlex.quote(str(os_release)))])
            self.assertEqual(code,0,err)
            with self.assertRaises(HarborError): parse_probe(out)
    def test_incomplete_probe_rejected(self):
        with self.assertRaises(HarborError): parse_probe("ID=ubuntu\nVERSION=24.04")
    def test_docker_plan_only_fresh_ubuntu(self):
        p=docker_install_plan(probe())
        self.assertTrue(p.requires_admin)
        self.assertIn("docker.io docker-compose-v2",p.preview)
        self.assertIn("--no-remove",p.preview); self.assertIn("systemctl enable --now docker",p.preview)
        self.assertNotIn("curl",p.preview); self.assertNotIn("usermod",p.preview)
        for invalid in (probe(version="22.04"),probe(docker=True),probe(dockerd=True),probe(socket=True),probe(os_id="debian"),probe(systemd=False)):
            with self.subTest(invalid=invalid),self.assertRaises(HarborError): docker_install_plan(invalid)
    def test_portainer_loopback_default(self):
        p=portainer_plan()
        self.assertIn("127.0.0.1:9443:9443",p.preview)
        self.assertIn("portainer/portainer-ce:lts",p.preview)
        self.assertIn("/var/run/docker.sock:/var/run/docker.sock",p.preview)
        self.assertNotIn("8000:8000",p.preview)
        self.assertIn("loopback",p.summary)
    def test_portainer_explicit_network(self):
        p=portainer_plan("9444",True)
        self.assertIn("0.0.0.0:9444:9443",p.preview)
        self.assertIn("do not expose",p.next_steps)
    def test_portainer_existing_container_stops_without_mutating(self):
        commands=[]
        def run(s):
            commands.append(s.command); return 0,row("portainer","portainer/portainer-ce:lts"),""
        report=execute_plan(portainer_plan(),run)
        self.assertFalse(report.success); self.assertEqual(len(commands),1); self.assertIn("existing container",report.text)
    def test_portainer_existing_image_with_different_name_stops(self):
        report=execute_plan(portainer_plan(),lambda s:(0,row("custom-portainer","docker.io/portainer/portainer-ce:lts"),""))
        self.assertFalse(report.success)
    def test_portainer_existing_data_volume_stops(self):
        outputs=iter([(0,"",""),(0,"portainer_data\n","")])
        report=execute_plan(portainer_plan(),lambda s:next(outputs))
        self.assertFalse(report.success); self.assertEqual(report.completed,1)
    def test_portainer_verified_running(self):
        outputs=iter([(0,"",""),(0,"",""),(0,"abcdef",""),(0,row("portainer","portainer/portainer-ce:lts"),"")])
        result=execute_plan(portainer_plan(),lambda s:next(outputs))
        self.assertTrue(result.success); self.assertEqual(result.completed,4)
    def test_portainer_not_running_is_partial_failure(self):
        outputs=iter([(0,"",""),(0,"",""),(0,"id",""),(0,row("portainer","portainer/portainer-ce:lts","exited"),"")])
        result=execute_plan(portainer_plan(),lambda s:next(outputs))
        self.assertFalse(result.success); self.assertEqual(result.completed,3); self.assertIn("not confirmed running",result.text)
    def test_custom_container_validates_input(self):
        for name,image in [("bad;id","nginx:stable-alpine"),("ok","nginx;id"),("ok","--privileged"),("ok","a b")]:
            with self.assertRaises(HarborError): container_plan(name,image)
        with self.assertRaises(HarborError): container_plan("web","nginx:stable-alpine","8080","")
        with self.assertRaises(HarborError): container_plan("web","nginx:stable-alpine","70000","80")
    def test_custom_container_command_is_bounded(self):
        p=container_plan("web","nginx:stable-alpine","8080","80")
        args=shlex.split(p.steps[1].command)
        self.assertIn("127.0.0.1:8080:80",args)
        self.assertNotIn("--privileged",args); self.assertNotIn("--volume",args)
        self.assertEqual(args[-1],"nginx:stable-alpine")
    def test_volume_existing_not_modified(self):
        report=execute_plan(volume_plan("app_data"),lambda step:(0,"existing\napp_data\n",""))
        self.assertFalse(report.success); self.assertEqual(report.completed,0)
    def test_plan_stops_first_command_failure(self):
        called=[]
        def runner(step):
            called.append(step.title); return 42,"","package lock"
        report=execute_plan(docker_install_plan(probe()),runner)
        self.assertFalse(report.success); self.assertEqual(len(called),1); self.assertIn("Exit status: 42",report.text)
    def test_plan_timeout_not_automatically_retried(self):
        count=[]
        def runner(step):
            count.append(step.title); raise HarborError("The operation timed out.")
        r=execute_plan(portainer_plan(),runner)
        self.assertFalse(r.success); self.assertEqual(len(count),1)
    def test_setup_sudo_never_contains_password(self):
        cmd=setup_command(portainer_plan().steps[0],True,True)
        self.assertIn("sudo -S",cmd); self.assertIn("sudo -n -- docker",cmd); self.assertIn("</dev/null",cmd)
        self.assertNotIn(DUMMY,cmd)
    def test_probe_socket_and_compose_detection(self):
        p=parse_probe('ID=ubuntu\nVERSION="24.04"\nDOCKER=yes\nDOCKERD=yes\nSOCKET=yes\nCOMPOSE=no\nSYSTEMD=yes\nAPT=yes\n')
        self.assertTrue(p.docker and p.socket); self.assertFalse(p.compose or p.fresh_ubuntu)

class FakeSecret:
    class SchemaFlags: NONE=0
    class SchemaAttributeType: STRING=0
    class Schema:
        @staticmethod
        def new(name,flags,attr): return name
    COLLECTION_DEFAULT="default"
    def __init__(self): self.values={}
    def password_store_sync(self,schema,attrs,collection,label,password,cancellable):
        self.values[tuple(sorted(attrs.items()))]=password; return True
    def password_lookup_sync(self,schema,attrs,cancellable):
        return self.values.get(tuple(sorted(attrs.items())))
    def password_clear_sync(self,schema,attrs,cancellable):
        return self.values.pop(tuple(sorted(attrs.items())),None) is not None

class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.store=Store(self.t.name); self.p=Server.from_connection("server","username@box")
    def test_old_profiles_migrate_autoconnect_without_secret(self):
        row={"id":self.p.id,"name":self.p.name,"host":self.p.host,"user":self.p.user,"port":22}
        self.store.profiles.write_text(json.dumps([row]))
        self.assertTrue(self.store.load()[0].auto_connect)
    def test_auto_connect_can_be_disabled(self):
        p=Server.from_connection("server","username@box",auto_connect=False)
        self.store.save([p]); self.assertFalse(self.store.load()[0].auto_connect)
        self.assertNotIn("auto_connect",json.loads(self.store.profiles.read_text())[0])
    def test_last_selected_persists(self):
        self.store.set_last_selected(self.p); self.assertEqual(Store(self.t.name).last_selected(),self.p.id)
        self.store.set_last_selected(None); self.assertIsNone(self.store.last_selected())
    def test_keyring_save_lookup_forget(self):
        backend=FakeSecret(); ring=Keyring(backend)
        ring.save(self.p,DUMMY); self.assertEqual(ring.lookup(self.p),DUMMY)
        ring.clear(self.p); self.assertIsNone(ring.lookup(self.p))
    def test_keyring_endpoint_isolation(self):
        ring=Keyring(FakeSecret()); ring.save(self.p,DUMMY)
        changed=Server.from_connection("server","other@box",previous=self.p)
        self.assertEqual(changed.id,self.p.id)
        self.assertIsNone(ring.lookup(changed))
    def test_remember_marker_contains_no_secret(self):
        self.store.set_remembered(self.p,True)
        saved=(self.store.root/"remembered"/self.p.id).read_text()
        self.assertNotIn(DUMMY,saved); self.assertTrue(self.store.remembered(self.p))
        moved=Server.from_connection("server","other@box",previous=self.p)
        self.assertFalse(self.store.remembered(moved))
        self.store.set_remembered(self.p,False); self.assertFalse(self.store.remembered(self.p))
    def test_unavailable_keyring_no_fallback(self):
        ring=Keyring(object()); self.assertFalse(ring.available)
        for fn in (lambda:ring.save(self.p,DUMMY),lambda:ring.lookup(self.p),lambda:ring.clear(self.p)):
            with self.assertRaises(HarborError): fn()

class SudoTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.store=Store(self.t.name); self.p=Server.from_connection("server","username@box")
        self.store.trust(self.p,KeyCandidate(f"box ssh-ed25519 {KEY}",key_fingerprint(KEY),"ssh-ed25519"))
    def test_sudo_stdin_in_real_local_subprocess(self):
        rc,out,err=capture([sys.executable,"-c","import sys; print(sys.stdin.readline().strip())"],input_bytes=(DUMMY+"\n").encode())
        self.assertEqual((rc,out,err),(0,DUMMY+"\n",""))
    def test_sudo_password_not_in_argv_env_and_redacted(self):
        def fake(argv,timeout,env,input_bytes):
            self.assertNotIn(DUMMY," ".join(argv))
            self.assertFalse(any(DUMMY in str(v) for v in env.values()))
            self.assertEqual(input_bytes,(DUMMY+"\n").encode())
            return 0,"echo "+DUMMY,""
        with patch("serverharbor.core.capture",side_effect=fake):
            rc,out,err=run_remote(self.p,self.store,inventory_command("containers",True,True),sudo_password=DUMMY)
            self.assertEqual(rc,0); self.assertNotIn(DUMMY,out); self.assertIn("[redacted]",out)
    def test_no_admin_stdin_for_arbitrary_commands(self):
        with self.assertRaises(HarborError): run_remote(self.p,self.store,"cat",sudo_password=DUMMY)
    def test_sudo_password_requires_pinned_host(self):
        self.store.forget(self.p)
        with self.assertRaises(HarborError): run_remote(self.p,self.store,inventory_command("containers",True,True),sudo_password=DUMMY)
    def test_passwordless_validation_cannot_forward_secret_to_command(self):
        # Harmless stand-in sudo: validation does not consume stdin (NOPASSWD),
        # then dispatches the requested child. Child must get /dev/null.
        from serverharbor.core import admin_command
        with tempfile.TemporaryDirectory() as d:
            sudo=Path(d)/"sudo"
            sudo.write_text("#!/bin/sh\nif [ \"$1\" = -S ]; then exit 0; fi\n[ \"$1\" = -n ] && [ \"$2\" = -- ] || exit 99\nshift 2\nexec \"$@\"\n")
            sudo.chmod(0o700)
            rc,out,err=capture(["sh","-c",admin_command("cat",True)],input_bytes=(DUMMY+"\n").encode(),
                               env=dict(os.environ,PATH=d+":"+os.environ["PATH"]))
            self.assertEqual((rc,out,err),(0,"",""))
    def test_password_required_classification(self):
        self.assertTrue(sudo_needs_password((1,"","sudo: a password is required")))
        self.assertTrue(sudo_needs_password((1,"","Sorry, try again.")))
        self.assertFalse(sudo_needs_password((1,"","sudo: user not in sudoers")))
    def test_action_password_command(self):
        args=shlex.split(elevated_action("services","restart","ssh.service",True))
        self.assertEqual(args[:2],["sh","-c"])
        self.assertIn("sudo -S -p '' -v",args[2]); self.assertIn("sudo -n -- systemctl restart",args[2])
        self.assertIn("</dev/null",args[2]); self.assertNotIn(DUMMY,args)
