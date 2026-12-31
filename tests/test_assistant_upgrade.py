"""Evidence correlation, bounded log reads, follow-ups and widget lifecycle."""
import ast
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from serverharbor import assistant as a
from serverharbor.core import HarborError
from serverharbor.harborguard import section

NOW=1000
def fixture():
    return {
        "metrics":{"status":"ok","data":{"cpu":94.0,"memory":92.0,"disks":{"/":98,"/private/mount":50},
            "load":"2.1 / 1.6 / 1.2","uptime":7200,"memory_total_kib":8388608,"root_available_kib":1048576}},
        "services":section("services",0,"private.service loaded failed failed Confidential description",now=NOW),
        "docker":section("docker",0,json.dumps({"ID":"a"*12,"Names":"private-container","Image":"private-image",
                                               "State":"exited","Status":"Exited (137) 1 hour ago"}),now=NOW),
    }

class Correlation(unittest.TestCase):
    def test_multiple_evidence_hypotheses_not_proof(self):
        report=a.diagnose(fixture(),NOW)
        h=report["facts"]["hypotheses"]
        self.assertEqual(len(h),2)
        self.assertEqual(h[0]["priority"],"high")
        self.assertIn("coexist",h[0]["possible_cause"])
        self.assertIn("not established",h[1]["possible_cause"])
        aliases={r["alias"] for r in report["findings"]}
        for item in h: self.assertTrue(set(item["evidence_ids"])<=aliases)
    def test_137_without_pressure_not_oom_conclusion(self):
        r=fixture(); r["metrics"]["data"]["memory"]=30
        report=a.diagnose(r,NOW)
        f=next(r for r in report["findings"] if r["kind"]=="containers")
        self.assertEqual(f["exit_code"],137)
        self.assertIn("not proof",f["advice"])
        self.assertFalse(any("OOM" in h["possible_cause"] for h in report["facts"]["hypotheses"]))
    def test_docker_access_not_service_failure(self):
        r=fixture(); r["docker"]={"status":"inaccessible","data":{}}
        report=a.diagnose(r,NOW)
        self.assertEqual(report["facts"]["containers"],{})
        self.assertTrue(any("not evidence" in h["possible_cause"] for h in report["facts"]["hypotheses"]))
    def test_failed_daemon_and_unavailable_inventory(self):
        r=fixture(); r["docker"]={"status":"inaccessible","data":{}}
        r["services"]=section("services",0,"docker.service loaded failed failed Docker",now=NOW)
        h=a.diagnose(r,NOW)["facts"]["hypotheses"]
        self.assertTrue(any("runtime service" in i["possible_cause"] for i in h))
        self.assertTrue(any("permissions" in i["next_check"] for i in h))
    def test_clean_stopped_container_not_failure(self):
        r=fixture(); r["docker"]["data"]["private-container"][3]="exited"
        self.assertEqual(a.diagnose(r,NOW)["facts"]["containers"]["issues"],0)
    def test_projection_enriched_no_machine_names_or_ids(self):
        r=fixture(); r["metrics"]["data"]["hostname"]="private-host"
        r["docker"]["scope"]="sudo"
        report=a.diagnose(r,NOW)
        payload=json.loads(a.make_prompt(report,"General health",now=NOW))
        m=payload["observations"]["metrics"]
        self.assertEqual(m["load_1_5_15"],[2.1,1.6,1.2])
        self.assertEqual(m["memory_total_gib"],8)
        self.assertEqual(m["root_available_gib"],1)
        self.assertEqual(payload["observations"]["containers"]["access"],"sudo")
        text=json.dumps(payload)
        for value in ("private-service","private.service","private-container","private-image","private-host","private/mount","a"*12):
            self.assertNotIn(value,text)
    def test_malformed_load_not_forwarded(self):
        r=fixture();r["metrics"]["data"]["load"]="private-host / 2 / 3"
        self.assertNotIn("load_1_5_15",a.diagnose(r,NOW)["facts"]["metrics"])
    def test_followup_opt_in_and_scrubbed(self):
        report=a.diagnose(fixture(),NOW)
        empty=json.loads(a.make_prompt(report,"General health",now=NOW))
        self.assertEqual(empty["previous_unverified_advice"],"")
        follow=json.loads(a.make_prompt(report,"General health",question="what next?",now=NOW,
                             previous="Previous advice. password=PRIVATE"))
        self.assertIn("Previous advice",follow["previous_unverified_advice"])
        self.assertNotIn("PRIVATE",json.dumps(follow))
    def test_followup_size_bound(self):
        with self.assertRaises(HarborError): a.make_prompt(a.diagnose(fixture(),NOW),"General health",now=NOW,previous="x"*(a.MAX_FOLLOWUP+1))

class Logs(unittest.TestCase):
    def setUp(self):
        self.report=a.diagnose(fixture(),NOW)
        self.service=next(r for r in self.report["findings"] if r["kind"]=="services")
        self.container=next(r for r in self.report["findings"] if r["kind"]=="containers")
    def test_fixed_read_only_scope(self):
        service=a.log_probe(self.service); docker=a.log_probe(self.container)
        self.assertIn("journalctl",service); self.assertIn("private.service",service)
        self.assertIn("docker logs",docker); self.assertIn("a"*12,docker)
        for cmd in (service,docker):
            self.assertIn("head -c 8193",cmd)
            self.assertIn("timeout -k 1 10",cmd)
            self.assertNotIn("sudo",cmd); self.assertNotIn("restart",cmd)
    def test_reject_injected_target(self):
        for row,target in ((self.service,"x; touch /tmp/pwn.service"),(self.container,"bad-id; echo evil")):
            with self.assertRaises(HarborError): a.log_probe(dict(row,target=target))
    def test_reject_storage_target(self):
        with self.assertRaises(HarborError): a.log_probe(self.report["findings"][0])
    def test_real_shell_executes_fixed_probe_and_caps(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"journalctl"
            p.write_text("#!/bin/sh\nprintf 'No space left on device\\n'\nhead -c 20000 /dev/zero | tr '\\000' x\n")
            p.chmod(0o755)
            result=subprocess.run(a.log_probe(self.service),shell=True,capture_output=True,
                                  env=dict(os.environ,PATH=tmp+":"+os.environ["PATH"]),timeout=12)
            self.assertEqual(len(result.stdout),a.MAX_LOG_BYTES+1)
            observation=a.inspect_log((result.returncode,result.stdout.decode(),result.stderr.decode()))
            self.assertEqual(observation["status"],"partial")
            self.assertEqual(observation["signals"]["storage_full"],1)
    def test_real_shell_failure_not_reinterpreted_as_healthy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"docker"
            p.write_text("#!/bin/sh\necho permission denied >&2\nexit 1\n"); p.chmod(0o755)
            result=subprocess.run(a.log_probe(self.container),shell=True,capture_output=True,
                                  env=dict(os.environ,PATH=tmp+":"+os.environ["PATH"]),timeout=12)
            self.assertEqual(result.returncode,1)
            self.assertEqual(a.inspect_log((result.returncode,result.stdout.decode(),result.stderr.decode()))["status"],"unavailable")
    def test_journal_permission_no_files_not_reported_ok(self):
        res=a.inspect_log((0,"No journal files were opened due to insufficient permissions.",""))
        self.assertEqual(res["status"],"unavailable")
    def test_journal_partial_visibility(self):
        res=a.inspect_log((0,"Hint: You are currently not seeing messages from other users and the system.\nNo space left on device",""))
        self.assertEqual(res["status"],"partial")
        self.assertIn("storage_full",res["signals"])
    def test_keyword_signals_only_projected(self):
        text="private-host: no space left on device\nConnection refused\npassword=SECRET"
        res=a.inspect_log((0,text,""))
        self.assertNotIn("SECRET",res["excerpt"])
        report=a.attach_log(self.report,self.service["alias"],res)
        prompt=a.make_prompt(report,"Log explanation",now=NOW)
        self.assertIn("storage_full",prompt)
        self.assertIn("connection",prompt)
        self.assertNotIn("private-host",prompt);self.assertNotIn("SECRET",prompt)
        self.assertIn("private-host",report["logs"][self.service["alias"]]["excerpt"])
        self.assertEqual(self.report["logs"],{})
        self.assertTrue(any(self.service["alias"] in h["evidence_ids"] and "Storage-full" in h["possible_cause"] for h in report["facts"]["hypotheses"]))
    def test_log_failure_no_raw_response_retained(self):
        res=a.inspect_log((1,"private-token","other secret"))
        self.assertEqual(res,{"status":"unavailable","lines":0,"signals":{},"excerpt":""})
    def test_never_attach_to_nonexistent_or_storage_alias(self):
        for alias in ("F99",self.report["findings"][0]["alias"]):
            with self.assertRaises(HarborError): a.attach_log(self.report,alias,a.inspect_log((0,"foo","")))
    def test_bounded_distinct_log_targets(self):
        r=fixture()
        r["services"]["data"]={f"x{i}.service":["loaded","failed","failed"] for i in range(10)}
        report=a.diagnose(r,NOW)
        aliases=[x["alias"] for x in report["findings"] if x["kind"]=="services"]
        obs=a.inspect_log((0,"sample",""))
        for alias in aliases[:a.MAX_LOG_CHECKS]: report=a.attach_log(report,alias,obs)
        with self.assertRaises(HarborError): a.attach_log(report,aliases[a.MAX_LOG_CHECKS],obs)
        self.assertEqual(len(a.attach_log(report,aliases[0],obs)["logs"]),a.MAX_LOG_CHECKS)

ROOT=Path(__file__).parents[1]/"serverharbor"
def functions_from(path,names,namespace,cls=None):
    tree=ast.parse(path.read_text())
    nodes=tree.body if not cls else next(x.body for x in tree.body if isinstance(x,ast.ClassDef) and x.name==cls)
    snippet=ast.Module(body=[x for x in nodes if isinstance(x,ast.FunctionDef) and x.name in names],type_ignores=[])
    exec(compile(snippet,str(path),"exec"),namespace)
    return namespace

class FocusLifecycle(unittest.TestCase):
    def test_focus_cleared_before_remove_and_outside_preserved(self):
        events=[]
        class Window:
            def __init__(self): self.focus=None
            def get_focus(self): return self.focus
            def set_focus(self,value): events.append("focus");self.focus=value
        root=Window()
        class Node:
            def __init__(self,parent=None): self.parent=parent;self.children=[]
            def get_root(self): return root
            def get_parent(self): return self.parent
            def get_first_child(self): return self.children[0] if self.children else None
            def remove(self,node):
                events.append("remove"); self.children.remove(node);node.parent=None
        env=functions_from(ROOT/"widgets.py",{"release_focus","clear"},{"Gtk":SimpleNamespace(Window=Window)})
        panel=Node(); child=Node(panel);panel.children=[child];focus=Node(child);root.focus=focus
        env["clear"](panel)
        self.assertEqual(events,["focus","remove"])
        root.focus=Node();panel.children=[Node(panel)];events.clear()
        env["clear"](panel)
        self.assertEqual(events,["remove"])
        self.assertIsNotNone(root.focus)
    def test_idle_coalescing_and_closed_guard(self):
        callbacks=[]
        env=functions_from(ROOT/"assistant_ui.py",{"render_assistant"},
            {"GLib":SimpleNamespace(idle_add=lambda f: callbacks.append(f))},"AssistantMixin")
        rendered=[]
        obj=SimpleNamespace(closed=False,render_assistant_now=lambda:rendered.append(1))
        env["render_assistant"](obj);env["render_assistant"](obj)
        self.assertEqual(len(callbacks),1)
        self.assertEqual(rendered,[])
        self.assertFalse(callbacks.pop()())
        self.assertEqual(rendered,[1])
        env["render_assistant"](obj);obj.closed=True
        self.assertFalse(callbacks.pop()()); self.assertEqual(rendered,[1])
    def test_smoke_rebuild_and_protection_wiring(self):
        app=(ROOT/"app.py").read_text()
        self.assertIn("PASS focused assistant redraw",app)
        self.assertIn("release_focus(self.sidebar)",app)
        ui=(ROOT/"assistant_ui.py").read_text()
        self.assertIn("docker_admin_command(pw is not None)",ui)
        self.assertIn("self.assistant_report is not report",ui)
        self.assertIn("self.confirm(\"Inspect selected recent logs?",ui)
        self.assertIn("diagnose(self.assistant_raw,report[\"time\"])",ui)
if __name__=="__main__": unittest.main()
