import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from serverharbor.core import (
    Server,Store,HarborError,AuthenticationError,PasswordChannel,parse_connection,parse_port,
    ssh_args,scan_key,run_remote,capture,KeyCandidate,key_fingerprint
)
KEY="dGVzdC1rZXktYmxvYg=="
SECRET="demo password with spaces and $chars"

class EasyConnectionTests(unittest.TestCase):
    def test_default_port(self):
        for p in (None,"","   ","22",22):
            self.assertEqual(parse_port(p),22)
        self.assertEqual(Server.new("Home","server.lan","user").port,22)
    def test_pasted_command(self):
        self.assertEqual(parse_connection("ssh user@192.168.1.100"),("192.168.1.100","user",22))
    def test_target_only(self):
        self.assertEqual(parse_connection("user@server.lan"),("server.lan","user",22))
    def test_custom_ports(self):
        for target,port in [("ssh -p 2222 user@box",None),("ssh -p2222 user@box",None),("user@box:2222",None),("user@box","2222")]:
            self.assertEqual(parse_connection(target,port),("box","user",2222))
    def test_ipv6_target(self):
        self.assertEqual(parse_connection("user@2001:db8::1"),("2001:db8::1","user",22))
        self.assertEqual(parse_connection("user@[2001:db8::1]:2222"),("2001:db8::1","user",2222))
    def test_conflicting_ports(self):
        with self.assertRaises(HarborError): parse_connection("ssh -p 2222 user@box","3333")
    def test_reject_unsupported_shell_content(self):
        for target in ("ssh user@box uptime","ssh -o ProxyCommand=bad user@box","ssh user@box; id","user@box && id","ssh -p '' user@box","user@box:","ssh user@","user@@host","hostname"):
            with self.subTest(target=target),self.assertRaises(HarborError): parse_connection(target)
    def test_optional_display_name_and_format(self):
        s=Server.from_connection("","user@server.lan")
        self.assertEqual(s.name,"server.lan")
        self.assertEqual(s.destination,"user@server.lan")
        self.assertEqual(s.terminal_command,"ssh user@server.lan")
        ipv6=Server.from_connection("IPv6","user@[2001:db8::1]:2222")
        self.assertEqual(ipv6.destination,"user@[2001:db8::1]:2222")
        self.assertEqual(ipv6.terminal_command,"ssh -p 2222 user@2001:db8::1")
    def test_rename_keeps_identity(self):
        s=Server.from_connection("Old","user@box")
        edited=Server.from_connection("Renamed","user@box",previous=s)
        self.assertEqual(edited.id,s.id)
    def test_endpoint_change_new_identity(self):
        s=Server.from_connection("Old","user@box")
        for target,port in [("user@other",None),("user@box","2222")]:
            self.assertNotEqual(Server.from_connection("New",target,port,previous=s).id,s.id)
    def test_remove_persists_and_does_not_resurrect(self):
        with tempfile.TemporaryDirectory() as d:
            a=Store(d); old=Server.from_connection("Old","user@box"); survivor=Server.from_connection("Live","user@other")
            a.upsert(old); a.upsert(survivor)
            self.assertEqual(a.delete(old),[survivor])
            self.assertEqual(Store(d).load(),[survivor])
            new=Server.from_connection("New","user@third"); a.upsert(new)
            self.assertEqual(Store(d).load(),[survivor,new])
            self.assertEqual(a.delete(old),[survivor,new])
    def test_persist_edit_and_pin_invalidation(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(d); a=Server.from_connection("Original","user@box")
            st.upsert(a); st.trust(a,KeyCandidate(f"box ssh-ed25519 {KEY}",key_fingerprint(KEY),"ssh-ed25519"))
            renamed=Server.from_connection("Renamed","user@box",previous=a)
            self.assertEqual(st.upsert(renamed,a),[renamed]); self.assertTrue(st.trusted(renamed))
            moved=Server.from_connection("Moved","user@other",previous=renamed)
            self.assertEqual(st.upsert(moved,renamed),[moved]); self.assertFalse(st.trusted(moved))
            st.purge(renamed); self.assertFalse(st.trusted(renamed))
            self.assertEqual(Store(d).load(),[moved])
    def test_error_includes_terminal_address(self):
        p=Server.from_connection("Server","user@server.lan")
        with patch("serverharbor.core.shutil.which",return_value="/usr/bin/ssh-keyscan"),patch("serverharbor.core.capture",return_value=(1,"","unable to resolve")):
            with self.assertRaisesRegex(HarborError,"ssh user@server.lan"): scan_key(p)

class PasswordTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.store=Store(self.t.name); self.p=Server.from_connection("Server","user@box")
        self.store.trust(self.p,KeyCandidate(f"box ssh-ed25519 {KEY}",key_fingerprint(KEY),"ssh-ed25519"))
    def test_pipe_delivery_and_cleanup(self):
        with PasswordChannel(SECRET) as env:
            path=Path(env["SERVERHARBOR_ASKPASS_FIFO"])
            self.assertEqual(path.parent.stat().st_mode&0o777,0o700)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertFalse(any(SECRET in str(v) for v in env.values()))
            rc,out,err=capture([env["SSH_ASKPASS"],"user@box's password:"],3,env=env)
            self.assertEqual((rc,out,err),(0,SECRET+"\n",""))
        self.assertFalse(path.exists()); self.assertFalse(path.parent.exists())
    def test_host_confirmation_refused(self):
        with PasswordChannel(SECRET) as env:
            result=capture([env["SSH_ASKPASS"],"Are you sure you want to continue connecting (yes/no)?"],3,env=dict(env,SSH_ASKPASS_PROMPT="confirm"))
            self.assertNotEqual(result[0],0); self.assertEqual(result[1],"")
            rc,out,err=capture([env["SSH_ASKPASS"],"user@box's password:"],3,env=env)
            self.assertEqual((rc,out,err),(0,SECRET+"\n",""))
    def test_invalid_secret(self):
        for pw in ("","a\nb","a\x00b","a"*4097):
            with self.assertRaises(HarborError): PasswordChannel(pw)
    def test_publickey_failure_detected(self):
        with patch("serverharbor.core.capture",return_value=(255,"","user@box: Permission denied (publickey,password).\n")):
            with self.assertRaises(AuthenticationError): run_remote(self.p,self.store,"uptime")
    def test_password_mode_no_unsafe_fallback(self):
        args=ssh_args(self.p,self.store.known_hosts(self.p),True)
        for opt in ("BatchMode=no","StrictHostKeyChecking=yes","PasswordAuthentication=yes","PubkeyAuthentication=no","NumberOfPasswordPrompts=1","KbdInteractiveAuthentication=no"):
            self.assertIn(opt,args)
        self.assertNotIn("BatchMode=yes",args)
    def test_password_not_in_argv_or_env(self):
        def fake_subprocess(argv,timeout,env):
            self.assertFalse(any(SECRET in str(a) for a in argv))
            self.assertFalse(any(SECRET in str(a) for a in env.values()))
            self.assertEqual(env["SSH_ASKPASS_REQUIRE"],"force")
            result=subprocess.run([env["SSH_ASKPASS"],"user@box's password:"],capture_output=True,text=True,env=env,timeout=4)
            self.assertEqual(result.stdout,SECRET+"\n")
            return 0,"ok",""
        with patch("serverharbor.core.capture",side_effect=fake_subprocess):
            self.assertEqual(run_remote(self.p,self.store,"uptime",password=SECRET),(0,"ok",""))
    def test_untrusted_password_connection_refused(self):
        self.store.forget(self.p)
        with patch("serverharbor.core.capture") as mocked:
            with self.assertRaises(HarborError): run_remote(self.p,self.store,"uptime",password=SECRET)
            mocked.assert_not_called()
    @unittest.skipUnless(shutil.which("ssh"),"OpenSSH missing")
    def test_real_openssh_password_config(self):
        args=ssh_args(self.p,self.store.known_hosts(self.p),True)
        rc,out,err=capture(args[:1]+["-G"]+args[1:])
        self.assertEqual(rc,0,err)
        self.assertIn("preferredauthentications password",out)
        self.assertIn("stricthostkeychecking true",out)
        self.assertIn("passwordauthentication yes",out)
    def test_hostkey_mismatch_does_not_trigger_password(self):
        with patch("serverharbor.core.capture",return_value=(255,"","Host key verification failed.")):
            with self.assertRaises(HarborError) as e: run_remote(self.p,self.store,"uptime")
            self.assertNotIsInstance(e.exception,AuthenticationError)
