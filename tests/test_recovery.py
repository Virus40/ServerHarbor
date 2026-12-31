import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from serverharbor.core import Store,Server,HarborError,AuthenticationError,METRIC_COMMAND
from serverharbor.credentials import Keyring,first_sign_in
from serverharbor.harborguard import section,parse_scan,DOCKER_PROBE
from serverharbor.recovery import analyze,execute,load_journal,journal_path,acknowledge_uncertain,case_id
from test_harborguard import METRICS,framed,docker
from test_setup_credentials import FakeSecret,DUMMY

SAFE_METRICS=METRICS.replace("96 4 96%","50 50 50%").replace("90 10 90%","40 60 40%")
NOW=1000
ID="1"*32
SCOPE="2"*64
FAILED="example.service loaded failed failed Example"
HEALTHY="example.service loaded active running Example"

def report(**overrides):
    data={"metrics":(0,SAFE_METRICS),"services":(0,FAILED),"docker":(0,docker("Up 1 min (unhealthy)"))}
    data.update(overrides)
    return parse_scan(framed(True,data),True,now=NOW)

def target(kind="services",r=None):
    return next(c for c in analyze(r or report(),now=NOW)["cases"] if c["kind"]==kind)

class DiagnosisTests(unittest.TestCase):
    def test_prioritizes_and_plans_exact_services_and_containers(self):
        r=analyze(report(),now=NOW)
        self.assertEqual(r["coverage"],5)
        self.assertEqual(target()["command"],"systemctl start --no-pager --no-ask-password -- example.service")
        self.assertEqual(target("docker")["command"],"docker restart "+"a"*64)
        self.assertTrue(any(c["kind"]=="metrics" for c in r["cases"]))
    def test_related_history_exact_target_and_window(self):
        events=[{"kind":"services","time":NOW-2,"text":"example.service: loaded / active / running → failed"},
                {"kind":"services","time":NOW-1,"text":"other-example.service: unrelated"},
                {"kind":"docker","time":NOW-1,"text":"example.service: not service"},
                {"kind":"services","time":NOW+1,"text":"example.service: future"},
                {"kind":"services","time":NOW-90000,"text":"example.service: old"}]
        cases=analyze(report(),events,now=NOW)["cases"]
        case=next(c for c in cases if c["kind"]=="services")
        self.assertEqual(len(case["related"]),1)
    def test_changed_configuration_is_review_only(self):
        r=analyze(report(),drift={"/home/admin/compose.yaml":"Content changed","/home/admin/other.json":"No saved baseline"},now=NOW)
        case=next(c for c in r["cases"] if c["kind"]=="config")
        self.assertIsNone(case["command"])
        self.assertEqual(r["drift_unavailable"],1)
    def test_stale_data_not_used(self):
        r=analyze(report(),now=NOW+181)
        self.assertEqual(r["coverage"],0)
        self.assertFalse(r["cases"])
    def test_critical_storage_blocks_actions(self):
        r=analyze(report(metrics=(0,METRICS)),now=NOW)
        self.assertTrue(r["critical_storage"])
        self.assertTrue(all(c["command"] is None for c in r["cases"]))
    def test_missing_metrics_blocks_actions(self):
        r=analyze(report(metrics=(1,"")),now=NOW)
        self.assertIn("metrics",r["missing"])
        self.assertIsNone(next(c for c in r["cases"] if c["kind"]=="services")["command"])
    def test_protected_service_no_guided_action(self):
        r=report(services=(0,"sshd.service loaded failed failed SSH"))
        self.assertIsNone(target(r=r)["command"])
    def test_sudo_scope_never_mutated(self):
        r=report(); r["docker"]["scope"]="sudo"
        self.assertIsNone(target("docker",r)["command"])
    def test_restarting_or_dead_containers_manual(self):
        for state,status in (("restarting","Restarting"),("dead","Dead")):
            r=report(docker=(0,docker(status,state)))
            self.assertIsNone(target("docker",r)["command"])
    def test_injection_rejected_at_command_construction(self):
        r=report(services=(0,"bad;command.service loaded failed failed Example"))
        self.assertIsNone(target(r=r)["command"])
    def test_stopped_clean_container_not_incident(self):
        r=analyze(report(docker=(0,docker("Exited (0)","exited"))),now=NOW)
        self.assertFalse(any(c["kind"]=="docker" for c in r["cases"]))

class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=self.tmp.name; self.case=target()
        self.calls=[]
    def run_case(self,outputs,case=None,pro=lambda:True,stamp=NOW):
        queue=iter(outputs)
        def runner(cmd,data,timeout,elevated):
            self.calls.append(cmd)
            self.assertIsNone(data); self.assertFalse(elevated)
            if cmd.startswith("systemctl start"):
                self.assertEqual(load_journal(self.root,ID,SCOPE)["runs"][-1]["status"],"action dispatched")
            out=next(queue)
            if isinstance(out,Exception): raise out
            return out
        return execute(self.root,ID,SCOPE,case or self.case,stamp,runner,pro,now=NOW)
    def test_verified_action_rechecks_then_dispatches_once(self):
        row=self.run_case([(0,SAFE_METRICS,""),(0,FAILED,""),(0,"",""),(0,HEALTHY,"")])
        self.assertEqual(row["status"],"verified healthy")
        self.assertEqual(len(self.calls),4)
        self.assertEqual(self.calls.count(self.case["command"]),1)
        self.assertEqual(load_journal(self.root,ID,SCOPE)["runs"][0],row)
    def test_changed_service_never_dispatches(self):
        row=self.run_case([(0,SAFE_METRICS,""),(0,HEALTHY,"")])
        self.assertEqual(row["status"],"blocked")
        self.assertNotIn(self.case["command"],self.calls)
    def test_disk_full_at_preflight_stops(self):
        row=self.run_case([(0,METRICS,"")])
        self.assertEqual(row["status"],"blocked")
        self.assertEqual(self.calls,[METRIC_COMMAND])
    def test_incomplete_preflight_stops(self):
        row=self.run_case([(0,SAFE_METRICS,""),(1,"","")])
        self.assertEqual(row["status"],"blocked")
    def test_license_revokes_before_dispatch(self):
        checks=iter([True,False])
        row=self.run_case([(0,SAFE_METRICS,""),(0,FAILED,"")],pro=lambda:next(checks))
        self.assertEqual(row["status"],"blocked")
        self.assertEqual(len(self.calls),2)
    def test_expired_plan_no_commands(self):
        with self.assertRaises(HarborError): self.run_case([],stamp=NOW-181)
        self.assertFalse(self.calls)
    def test_no_pro_no_commands(self):
        with self.assertRaises(HarborError): self.run_case([],pro=lambda:False)
        self.assertFalse(self.calls)
    def test_tampered_command_no_commands(self):
        case=dict(self.case,command="rm -rf /")
        with self.assertRaises(HarborError): self.run_case([],case=case)
        self.assertFalse(self.calls)
    def test_uncertain_mutation_requires_acknowledgement(self):
        row=self.run_case([(0,SAFE_METRICS,""),(0,FAILED,""),HarborError("disconnect")])
        self.assertEqual(row["status"],"outcome unknown")
        self.assertEqual(len(self.calls),3)
        with self.assertRaises(HarborError): self.run_case([])
        self.assertEqual(len(self.calls),3)
        acknowledge_uncertain(self.root,ID,SCOPE,pro=True)
        self.assertEqual(load_journal(self.root,ID,SCOPE)["runs"][0]["status"],"review acknowledged")
    def test_success_without_verification_not_healthy(self):
        row=self.run_case([(0,SAFE_METRICS,""),(0,FAILED,""),(0,"",""),(0,FAILED,"")])
        self.assertEqual(row["status"],"needs review")
    def test_nonzero_no_retry(self):
        row=self.run_case([(0,SAFE_METRICS,""),(0,FAILED,""),(1,"","")])
        self.assertEqual(row["status"],"command failed")
        self.assertEqual(len(self.calls),3)
    def test_container_replacement_before_action_blocked(self):
        case=target("docker")
        row=self.run_case([(0,SAFE_METRICS,""),(0,docker("Up 1 min (unhealthy)",identifier="b"*64),"")],case=case)
        self.assertEqual(row["status"],"blocked")
    def test_container_starting_not_confirmed(self):
        case=target("docker")
        row=self.run_case([(0,SAFE_METRICS,""),(0,docker("Up 1 min (unhealthy)"),""),(0,"",""),(0,docker("Up 2 sec (health: starting)"),"")],case=case)
        self.assertEqual(row["status"],"needs review")
    def test_journal_scope_isolation(self):
        self.run_case([(0,METRICS,"")])
        with self.assertRaises(HarborError): load_journal(self.root,ID,"3"*64)
    def test_journal_preparation_failure_never_dispatches(self):
        with patch("serverharbor.recovery._save_journal",side_effect=OSError("disk full")):
            with self.assertRaises(OSError): self.run_case([])
        self.assertFalse(self.calls)
    def test_dispatch_record_failure_stops_action(self):
        from serverharbor.recovery import _save_journal
        counter=0
        def save(*args):
            nonlocal counter
            counter+=1
            if counter==2: raise OSError("disk full")
            return _save_journal(*args)
        with patch("serverharbor.recovery._save_journal",side_effect=save):
            with self.assertRaises(OSError): self.run_case([(0,SAFE_METRICS,""),(0,FAILED,"")])
        self.assertEqual(len(self.calls),2)

class SignInTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store=Store(self.tmp.name); self.p=Server.from_connection("Example","admin@example.test")
        self.backend=FakeSecret(); self.ring=Keyring(self.backend)
    def test_first_login_saves_before_metrics(self):
        with patch("serverharbor.credentials.run_remote",return_value=(0,"","")) as run:
            self.assertEqual(first_sign_in(self.ring,self.store,self.p,DUMMY,True),"Password saved • verified")
            self.assertEqual(run.call_args.args[2],"true")
        self.assertTrue(self.store.remembered(self.p))
        self.assertEqual(Keyring(self.backend).lookup(self.p),DUMMY)
    def test_rejected_first_login_never_saves(self):
        with patch("serverharbor.credentials.run_remote",side_effect=AuthenticationError("not accepted")):
            with self.assertRaises(AuthenticationError): first_sign_in(self.ring,self.store,self.p,DUMMY,True)
        self.assertFalse(self.store.remembered(self.p)); self.assertIsNone(self.ring.lookup(self.p))
    def test_nonzero_probe_not_saved(self):
        with patch("serverharbor.credentials.run_remote",return_value=(1,"","")):
            with self.assertRaises(HarborError): first_sign_in(self.ring,self.store,self.p,DUMMY,True)
        self.assertFalse(self.store.remembered(self.p))
    def test_portal_save_does_not_query_unrelated_collection(self):
        with patch.object(self.ring,"_portal_version",return_value=1),patch.object(self.ring,"_persistent_collection",side_effect=AssertionError("wrong backend")):
            self.ring.save(self.p,DUMMY)
            self.assertEqual(self.ring.probe()[0],"ready")
        self.assertEqual(self.ring.lookup(self.p),DUMMY)
    def test_portal_save_uses_default_collection(self):
        with patch.object(self.ring,"_portal_version",return_value=1),patch.object(self.backend,"password_store_sync",wraps=self.backend.password_store_sync) as store:
            self.ring.save(self.p,DUMMY)
            self.assertIsNone(store.call_args.args[2])
