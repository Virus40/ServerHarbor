import ast
import base64
import json
import os
import shlex
import tempfile
import unittest
from pathlib import Path

from serverharbor.core import HarborError, Store, Server, capture
from serverharbor.harborguard import (scan_command,parse_scan,section,findings,coverage,
    BASIC,ADVANCED,DOCKER_PROBE,docker_admin_command,record_scan,load_history,history_path,compare)

ROOT=Path(__file__).resolve().parents[1]
ID="a"*32

def docker(status="Up 2 hours",state="running",identifier="a"*64,image="example/app:latest"):
    return json.dumps({"ID":identifier,"Names":"example","State":state,"Image":image,"Status":status})

METRICS="""@@HOST
example
@@OS
Linux
@@KERNEL
6.8
@@CPU1
cpu 0 0 0 100 0 0 0 0
@@CPU2
cpu 95 0 0 105 0 0 0 0
@@MEM
MemTotal: 100000 kB
MemAvailable: 5000 kB
@@UPTIME
200.0 200.0
@@LOAD
1.00 2.00 3.00 1/2 3
@@DISK
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/example 100 96 4 96% /
/dev/other 100 90 10 90% /data
@@END
"""

def framed(pro=False, overrides=None):
    values={"metrics":(0,METRICS),"services":(0,"a.service loaded failed failed Example"),
        "docker":(0,docker()),"listeners":(0,"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"),
        "packages":(0,"installed\texample\t1.0")}
    values.update(overrides or {})
    return (0,"".join("HG "+k+" "+str(values[k][0])+"\n"+base64.b64encode(values[k][1].encode()).decode()+"\n"
                    for k in BASIC+(ADVANCED if pro else ()))+"HG END\n","")

class ProbeTests(unittest.TestCase):
    def test_free_scan_only_basic(self):
        self.assertEqual(set(parse_scan(framed())),set(BASIC))
        self.assertNotIn("dpkg-query",scan_command(False))
        self.assertNotIn("ss -H",scan_command(False))
        self.assertNotIn("sudo",scan_command(False))
    def test_pro_scan_and_coverage(self):
        report=parse_scan(framed(True),True,now=123)
        self.assertEqual(coverage(report,True),(5,5))
        self.assertEqual(report["packages"]["data"],{"example":["1.0"]})
        self.assertEqual(report["listeners"]["data"],{"tcp 0.0.0.0:22":"listening"})
        self.assertEqual(report["docker"]["time"],123)
    def test_blank_successful_inventory(self):
        report=parse_scan(framed(overrides={"docker":(0,""),"services":(0,"")}))
        self.assertEqual(coverage(report),(3,3))
        self.assertEqual(report["docker"]["data"],{})
    def test_inaccessible_not_healthy(self):
        r=parse_scan(framed(overrides={"docker":(1,"permission denied"),"services":(127,"not found")}))
        self.assertEqual(coverage(r),(1,3))
        self.assertEqual(r["docker"]["status"],"inaccessible")
        self.assertEqual(r["services"]["status"],"unavailable")
        self.assertNotIn("permission denied",json.dumps(r))
    def test_nonzero_and_truncated_response(self):
        for result in [(1,"",""),(0,"HG END\n",""),(0,framed()[1].replace("HG END","HG extra"),"")]:
            with self.assertRaises(HarborError): parse_scan(result)
    def test_invalid_base64(self):
        s=framed()[1].splitlines(); s[1]="!not-base64!"
        with self.assertRaises(HarborError): parse_scan((0,"\n".join(s),""))
    def test_bad_rows_are_not_empty_success(self):
        for k,raw in [("services","unexpected line"),("docker","bad JSON"),("metrics","invalid"),("listeners","bad"),("packages","invalid")]:
            with self.subTest(k=k):
                self.assertEqual(section(k,0,raw)["status"],"invalid")
    def test_partial_metrics_preserve_resource_findings(self):
        raw=METRICS.replace("/dev/example 100 96 4 96% /\n","")
        result=section("metrics",0,raw)
        self.assertEqual(result["status"],"partial")
        self.assertEqual(coverage({"metrics":result}),(0,3))
        self.assertTrue(any(i["title"]=="Memory pressure" for i in findings({"metrics":result})))
    def test_partial_filesystem_rows_do_not_claim_complete(self):
        raw=METRICS.replace("/dev/other 100 90 10 90% /data","/dev/other malformed /data")
        result=section("metrics",0,raw)
        self.assertEqual(result["status"],"partial")
    def test_dupe_service_is_not_complete(self):
        self.assertEqual(section("services",0,"a.service loaded active running A\na.service loaded active running A")["status"],"invalid")
    def test_docker_projection_does_not_request_secrets(self):
        self.assertNotIn("{{json .}}",DOCKER_PROBE)
        for forbidden in (".Command",".Labels",".Env","inspect","restart","rm "):
            self.assertNotIn(forbidden,DOCKER_PROBE)
        self.assertIn("sudo -n -- docker ps",docker_admin_command())
        self.assertIn("sudo -S",docker_admin_command(True))
    def test_framing_actual_shell_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)
            for name,raw in {"docker":docker(),"systemctl":"a.service loaded active running HG END",
                             "ss":"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*","dpkg-query":"installed\texample\t1.0"}.items():
                exe=path/name; exe.write_text("#!/bin/sh\nprintf '%s\\n' "+shlex.quote(raw)+"\n"); exe.chmod(0o700)
            env=dict(os.environ,PATH=d+":"+os.environ["PATH"])
            rc,out,err=capture(shlex.split(scan_command(True)),timeout=20,env=env)
            self.assertEqual(rc,0,err)
            report=parse_scan((rc,out,err),True)
            for k in ("services","docker","listeners","packages"):
                self.assertEqual(report[k]["status"],"ok",k)
    def test_packages_multiple_versions_and_uninstalled(self):
        s=section("packages",0,"installed\tkernel.x86_64\t1.0\ninstalled\tkernel.x86_64\t2.0\nconfig-files\told\t3")
        self.assertEqual(s["data"],{"kernel.x86_64":["1.0","2.0"]})
        self.assertEqual(section("packages",0,"pkg 1.0")["data"],{"pkg":["1.0"]})
    def test_socket_sharing_is_not_conflict(self):
        s=section("listeners",0,"udp UNCONN 0 0 *:5353 *:*\nudp UNCONN 0 0 *:5353 *:*")
        self.assertEqual(s["data"],{"udp *:5353":"listening"})
        self.assertEqual(findings({"listeners":s}),[])

class FindingsTests(unittest.TestCase):
    def test_failure_and_pressure(self):
        r=parse_scan(framed(overrides={"docker":(0,docker("Up 1 minute (unhealthy)"))}))
        issues=findings(r)
        self.assertEqual(len(issues),6)
        self.assertEqual(sum(x["level"]=="critical" for x in issues),3)
        self.assertTrue(any("Low space: /data"==x["title"] for x in issues))
    def test_clean_exit_not_failure(self):
        for status,state,expected in [("Exited (0) 1 minute ago","exited",0),
                ("Exited (1) 1 minute ago","exited",1),("Restarting (1) 1 second ago","restarting",1),
                ("Up 5 minutes (healthy)","running",0),("Up 1 second (health: starting)","running",0),
                ("Created","created",0),("Dead","dead",1)]:
            with self.subTest(state=state,status=status):
                self.assertEqual(len(findings({"docker":section("docker",0,docker(status,state))})),expected)
    def test_inaccessible_check_no_fake_container_issue(self):
        self.assertEqual(findings({"docker":section("docker",1,"whatever")}),[])

class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=self.tmp.name
    def tearDown(self): self.tmp.cleanup()
    def save(self,report): return record_scan(self.root,ID,report,pro=True)
    def test_free_cannot_write(self):
        with self.assertRaises(HarborError): record_scan(self.root,ID,parse_scan(framed()),pro=False)
        self.assertFalse(history_path(self.root,ID).exists())
    def test_first_baseline_and_unchanged_scan(self):
        self.assertEqual(len(self.save(parse_scan(framed(True),True,now=10))["events"]),5)
        self.assertEqual(len(self.save(parse_scan(framed(True),True,now=20))["events"]),5)
        self.assertEqual(history_path(self.root,ID).stat().st_mode & 0o777,0o600)
    def test_actual_changes(self):
        self.save(parse_scan(framed(True),True,now=10))
        new=parse_scan(framed(True,{"packages":(0,"installed\texample\t2.0"),
                                   "docker":(0,docker(identifier="b"*64)),
                                   "services":(0,"a.service loaded active running Example")}),True,now=20)
        out=self.save(new)
        self.assertEqual(len(out["events"]),8)
        self.assertIn("1.0 → 2.0",str(out["events"]))
        self.assertIn("bbbbbbbbbbbb",str(out["events"]))
    def test_failure_keeps_baseline_no_false_removals(self):
        self.save({"docker":section("docker",0,docker(),now=10)})
        failed=self.save({"docker":section("docker",1,"",now=20)})
        self.assertIn("example",failed["baseline"]["docker"]["data"])
        self.assertEqual(len(failed["events"]),1)
        done=self.save({"docker":section("docker",0,"",now=30)})
        self.assertIn("no longer observed",done["events"][-1]["text"])
    def test_partial_metrics_does_not_erase_mounts(self):
        self.save({"metrics":section("metrics",0,METRICS,now=10)})
        raw=METRICS.replace("/dev/example 100 96 4 96% /\n","")
        out=self.save({"metrics":section("metrics",0,raw,now=20)})
        self.assertIn("/",out["baseline"]["metrics"]["data"])
        self.assertEqual(len(out["events"]),1)
    def test_privilege_scope_change_new_baseline(self):
        self.save({"docker":section("docker",0,docker(),now=10)})
        out=self.save({"docker":section("docker",0,"",scope="sudo",now=20)})
        self.assertEqual(out["events"][-1]["text"],"Baseline captured (sudo access).")
    def test_ordering_and_profile_isolation(self):
        self.save({"docker":section("docker",0,docker(),now=20)})
        out=self.save({"docker":section("docker",0,"",now=10)})
        self.assertIn("example",out["baseline"]["docker"]["data"])
        self.assertEqual(load_history(self.root,"b"*32)["events"],[])
    def test_drift_bound_and_path_guard(self):
        events=compare("packages",{}, {f"p{i}":["1"] for i in range(1000)},1)
        self.assertEqual(len(events),100)
        self.assertIn("additional changes",events[-1]["text"])
        with self.assertRaises(HarborError): history_path(self.root,"../../example")
    def test_corrupt_history_preserved(self):
        path=history_path(self.root,ID); path.parent.mkdir(); path.write_text("bad!")
        with self.assertRaises(HarborError): self.save(parse_scan(framed()))
        self.assertEqual(path.read_text(),"bad!")
    def test_history_removed_on_purge(self):
        store=Store(self.root); p=Server.new("Example","example.invalid","username")
        record_scan(self.root,p.id,parse_scan(framed()),pro=True)
        store.purge(p)
        self.assertFalse(history_path(self.root,p.id).exists())

class IntegrationTests(unittest.TestCase):
    def test_guard_tab_uses_entitlement_and_pinned_remote_job(self):
        src=(ROOT/"serverharbor"/"harborguard_ui.py").read_text()
        for token in ("self.management_guard()", "self.remote_job(p,scan_command(pro)", "if pro and self.pro and self.profile_allowed(p)", "if not self.pro or not self.profile_allowed(p)"):
            self.assertIn(token,src)
        self.assertNotIn("run_remote(",src)
    def test_downgrade_stops_and_hides_advanced_scans(self):
        src=(ROOT/"serverharbor"/"billing_ui.py").read_text()
        self.assertIn("self.guard_auto=False",src)
        self.assertIn('if k in ("metrics","services","docker")',src)
