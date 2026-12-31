import base64
import json
import os
import shlex
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from serverharbor.core import *

SAMPLE="""@@HOST
home-server
@@OS
"Ubuntu 24.04.4 LTS"
@@KERNEL
6.8.0
@@CPU1
cpu  100 0 100 700 100 0 0 0 0 0
@@CPU2
cpu  140 0 120 740 100 0 0 0 0 0
@@MEM
MemTotal: 8000000 kB
MemAvailable: 2000000 kB
@@UPTIME
86401.99 0.0
@@LOAD
0.20 0.34 1.20 2/200 123
@@DISK
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/nvme0n1p2 1000 750 200 79% /
/dev/sda1 2000 50 1900 3% /mnt/my disk
@@END
"""
KEY=base64.b64encode(b"test-key-blob-not-a-real-key").decode()

class ProfileTests(unittest.TestCase):
    def test_ipv4(self): self.assertEqual(Server.new("A","192.168.1.2","username",22).host,"192.168.1.2")
    def test_ipv6(self): self.assertEqual(Server.new("A","2001:0db8::1","username",22).host,"2001:db8::1")
    def test_dns(self): self.assertEqual(validate_host("Server.LAN"),"server.lan")
    def test_dangerous_hosts(self):
        for h in ["-oProxyCommand=bad","ssh://host","a b","a;ls","a..b","a.-b","x"*64+".lan","foo\nbar"]:
            with self.subTest(h=h),self.assertRaises(HarborError): validate_host(h)
    def test_ports(self):
        for p in ["x",0,65536,-1,True,22.5,"99999999999"]:
            with self.subTest(p=p),self.assertRaises(HarborError): Server.new("A","a","u",p)
    def test_invalid_user(self):
        for u in ["root@host","-o","u;id","u\n", ""]:
            with self.subTest(u=u),self.assertRaises(HarborError): Server.new("A","a",u if u!="u\n" else "u\nzz",22)
    def test_invalid_name(self):
        with self.assertRaises(HarborError): Server.new("","host","u",22)
    def test_store_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            store=Store(d); p=Server.new("Name","server.lan","user",2222)
            store.save([p]); self.assertEqual(store.load(),[p])
            self.assertEqual(store.profiles.stat().st_mode&0o777,0o600)
    def test_corrupt_store_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            store=Store(d); store.profiles.write_text("bad")
            with self.assertRaises(HarborError): store.load()
            self.assertEqual(store.profiles.read_text(),"bad")
    def test_profile_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            store=Store(d); p=Server.new("Name","server.lan","user",2222)
            store.profiles.write_text(json.dumps([dict(asdict(p),id="../x")]))
            with self.assertRaises(HarborError): store.load()
    def test_empty_store(self):
        with tempfile.TemporaryDirectory() as d: self.assertEqual(Store(d).load(),[])

class TransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store=Store(self.tmp.name); self.server=Server.new("box","host.lan","username",2222)
        self.candidate=KeyCandidate(f"[host.lan]:2222 ssh-ed25519 {KEY}",key_fingerprint(KEY),"ssh-ed25519")
    def test_fingerprint(self):
        self.assertEqual(key_fingerprint(KEY),"SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(KEY)).digest()).decode().rstrip("="))
    @unittest.skipUnless(shutil.which("ssh-keygen"),"ssh-keygen missing")
    def test_real_ssh_key_fingerprint(self):
        dest=Path(self.tmp.name)/"host-key"
        code,out,err=capture(["ssh-keygen","-t","ed25519","-N","","-f",str(dest)])
        self.assertEqual(code,0,err)
        enc=dest.with_suffix(".pub").read_text().split()[1]
        code,out,err=capture(["ssh-keygen","-lf",str(dest.with_suffix(".pub"))])
        self.assertEqual(code,0,err)
        self.assertEqual(key_fingerprint(enc),out.split()[1])
    def test_invalid_key(self):
        with self.assertRaises(HarborError): key_fingerprint("bad!!!")
    def test_pin_and_forget(self):
        self.store.trust(self.server,self.candidate)
        path=self.store.known_hosts(self.server)
        self.assertTrue(self.store.trusted(self.server)); self.assertEqual(path.read_text(),self.candidate.line+"\n"); self.assertEqual(path.stat().st_mode&0o777,0o600)
        with self.assertRaises(HarborError): self.store.trust(self.server,self.candidate)
        self.store.forget(self.server); self.assertFalse(self.store.trusted(self.server))
    def test_wrong_host_pin(self):
        with self.assertRaises(HarborError): self.store.trust(self.server,KeyCandidate("wrong ssh-ed25519 "+KEY,key_fingerprint(KEY),"ssh-ed25519"))
    def test_untrusted_refused(self):
        with patch("serverharbor.core.capture") as call:
            with self.assertRaises(HarborError): run_remote(self.server,self.store,"uptime")
            call.assert_not_called()
    def test_ssh_args(self):
        args=ssh_args(self.server,self.store.known_hosts(self.server))
        self.assertIn("StrictHostKeyChecking=yes",args); self.assertIn("BatchMode=yes",args)
        self.assertIn("ForwardAgent=no",args); self.assertIn("GlobalKnownHostsFile=/dev/null",args)
        self.assertEqual(args[-2:],["--","username@host.lan"])
    @unittest.skipUnless(shutil.which("ssh"),"ssh missing")
    def test_real_openssh_config_parse(self):
        args=ssh_args(self.server,Path(self.tmp.name)/"a space"/"known")
        result=capture(args[:1]+["-G"]+args[1:])
        self.assertEqual(result[0],0,result[2])
        self.assertIn("stricthostkeychecking true",result[1])
        self.assertIn("userknownhostsfile "+str(Path(self.tmp.name)/"a space"/"known"),result[1])
    def test_remote_success(self):
        self.store.trust(self.server,self.candidate)
        with patch("serverharbor.core.capture",return_value=(0,"ok","")) as c:
            self.assertEqual(run_remote(self.server,self.store,"uptime"),(0,"ok","")); self.assertEqual(c.call_args.args[0][-1],"uptime")
    def test_host_key_failure(self):
        self.store.trust(self.server,self.candidate)
        with patch("serverharbor.core.capture",return_value=(255,"","Host key verification failed.")):
            with self.assertRaisesRegex(HarborError,"Host key verification failed"): run_remote(self.server,self.store,"uptime")
    def test_scan_prefers_ed25519(self):
        data=f"host.lan ssh-rsa {KEY}\nhost.lan ssh-ed25519 {KEY}\n"
        with patch("serverharbor.core.shutil.which",return_value="/usr/bin/ssh-keyscan"),patch("serverharbor.core.capture",return_value=(0,data,"")):
            self.assertEqual(scan_key(self.server),self.candidate)
    def test_capture_stdout_stderr(self):
        r=capture([sys.executable,"-c","import sys; print('ok'); print('err',file=sys.stderr); sys.exit(3)"])
        self.assertEqual(r,(3,"ok\n","err\n"))
    def test_capture_timeout(self):
        with self.assertRaisesRegex(HarborError,"timed out"): capture([sys.executable,"-c","import time; time.sleep(3)"],.1)
    def test_capture_limit(self):
        with self.assertRaisesRegex(HarborError,"safety limit"): capture([sys.executable,"-c","print('X'*10000)"],2,100)

class MetricTests(unittest.TestCase):
    def test_metrics(self):
        s=parse_metrics(SAMPLE); self.assertAlmostEqual(s.cpu,60); self.assertAlmostEqual(s.memory,75)
        self.assertEqual(s.host,"home-server"); self.assertEqual(s.root_disk,79); self.assertEqual(s.disks[1].mount,"/mnt/my disk")
        self.assertEqual(s.os,"Ubuntu 24.04.4 LTS"); self.assertEqual(s.uptime,86401.99)
    def test_invalid_metrics(self):
        for raw in [SAMPLE.replace("@@END",""),SAMPLE.replace("MemAvailable: 2000000","MemAvailable: 9000000"),SAMPLE.replace("cpu  140 0 120 740","cpu  100 0 100 700"),"not data"]:
            with self.subTest(raw=raw[:30]),self.assertRaises(HarborError): parse_metrics(raw)
    @unittest.skipUnless(Path("/proc/stat").exists(),"not Linux")
    def test_real_local_linux_metrics(self):
        rc,out,err=capture(["sh","-c",METRIC_COMMAND],10)
        self.assertEqual(rc,0,err); s=parse_metrics(out)
        self.assertTrue(0<=s.cpu<=100 and 0<=s.memory<=100); self.assertGreater(s.memory_total_kib,0)
    def test_history_and_csv(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(d); p=Server.new("N","host","user",22); s=parse_metrics(SAMPLE)
            st.record(p,s); st.record(p,s); self.assertEqual(len(st.history(p)),2)
            dest=Path(d)/"report.csv"; st.export_history(p,dest)
            self.assertEqual(dest.read_text().splitlines()[0],"time,cpu,memory,disk,load")
    def test_history_cap(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(d); p=Server.new("N","host","user",22); hist=st.root/"history"/(p.id+".json")
            atomic_text(hist,json.dumps([{"time":i} for i in range(1000)]))
            st.record(p,parse_metrics(SAMPLE)); self.assertEqual(len(st.history(p)),1000); self.assertEqual(st.history(p)[0]["time"],1)
    def test_service_parse(self):
        rows=parse_services("ssh.service loaded active running SSH Server\nfoo.service loaded inactive dead Foo")
        self.assertEqual(rows[0]["active"],"active"); self.assertEqual(rows[1]["name"],"foo.service")
    def test_docker_parse(self):
        raw=json.dumps({"ID":"123456789abc","Names":"gluetun","Image":"qmcgaw/gluetun","Status":"Up 5 days","State":"running","Ports":"1234/tcp"})
        self.assertEqual(parse_docker(raw)[0]["name"],"gluetun")
    def test_docker_invalid(self):
        with self.assertRaises(HarborError): parse_docker("bad")
    def test_service_actions(self):
        self.assertEqual(shlex.split(service_command("restart","ssh.service")),["systemctl","restart","--no-pager","--no-ask-password","--","ssh.service"])
        self.assertIn("journalctl",service_command("logs","ssh.service"))
        for name in ["x;id.service","$(id).service","x.service\n","-x.service"]:
            with self.assertRaises(HarborError): service_command("start",name)
        with self.assertRaises(HarborError): service_command("delete","ssh.service")
    def test_container_actions(self):
        self.assertEqual(docker_command("restart","123456789abc"),"docker restart 123456789abc")
        for action,container in [("rm","123456789abc"),("stop","name;rm"),("start","-x")]:
            with self.assertRaises(HarborError): docker_command(action,container)

if __name__=="__main__": unittest.main()
