import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from serverharbor import migration as m
from serverharbor.core import HarborError

SID="a"*32
TID="b"*32
SS="c"*64
TS="d"*64
NOW=1000

def fixture_probe(name,identity,home="/home/example",free=10**9):
    return {"home":home,"identity":identity,"hostname":name,"os":"Linux","arch":"x86_64","free":free,"docker":False,"compose":False,"packages":"apt-get","projects":[],"project_status":"unavailable"}

class UnitTests(unittest.TestCase):
    def test_reject_noncanonical_and_sensitive_paths(self):
        for path in ("/","relative","/a//b","/a/../b","/proc/cpuinfo","/home/user/.ssh/key","/etc/ssh/sshd_config","/home/user/.env","/home/user/.docker/config.json","/a\n/b","/dev/null"):
            with self.subTest(path=path), self.assertRaises(HarborError): m.path_check(path)
    def test_reject_overlapping_roots_even_with_intervening_prefix(self):
        with self.assertRaises(HarborError): m.roots_check(["/a","/a-b","/a/b"])
    def test_duplicate_paths_rejected(self):
        with self.assertRaises(HarborError): m.roots_check(["/a","/a"])
    def test_path_with_spaces_allowed(self):
        self.assertEqual(m.path_check("/home/user/Game data/compose.yaml"),"/home/user/Game data/compose.yaml")
    def test_same_machine_refused(self):
        a=fixture_probe("alpha","1"*64)
        b=fixture_probe("beta","1"*64)
        with self.assertRaises(HarborError): m.pair_check(a,b,1)
    def test_target_space_reserve(self):
        a=fixture_probe("alpha","1"*64)
        b=fixture_probe("beta","2"*64,free=m.RESERVE)
        with self.assertRaises(HarborError): m.pair_check(a,b,1)
    def test_invalid_probe(self):
        for field,value in (("free",-1),("home","/a/.."),("docker","yes"),("identity","raw-id")):
            p=fixture_probe("alpha","1"*64); p[field]=value
            with self.subTest(field=field),self.assertRaises(HarborError): m.probe_check(p)
    def test_max_transfer_chunk_limit(self):
        e={"path":"/a","kind":"file","token":{"size":m.CHUNK*2+3}}
        batches=list(m.batches([e]))
        self.assertEqual([sum(x["length"] for x in b) for b in batches],[m.CHUNK,m.CHUNK,3])
        self.assertEqual([b[0]["offset"] for b in batches],[0,m.CHUNK,m.CHUNK*2])
    def test_empty_file_is_transferred(self):
        e={"path":"/a","kind":"file","token":{"size":0}}
        self.assertEqual(list(m.batches([e]))[0][0]["length"],0)
    def test_chunk_hash_mismatch_refused(self):
        with self.assertRaises(HarborError): m.validate_chunks([{"path":"/a","offset":0,"length":1}],[{"path":"/a","offset":0,"data":"YQ==","sha256":"0"*64}])
    def test_no_pro_cannot_preview(self):
        def no_call(*a): raise AssertionError("network not allowed")
        with self.assertRaises(HarborError): m.preview(no_call,no_call,["/a"],SS,TS,SID,TID,lambda:False)

class RemoteTests(unittest.TestCase):
    """Runs the exact fixed remote script locally in isolated fake endpoint homes."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="sh-migration-"); self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.src=self.base/"source"; self.src.mkdir()
        self.dst=self.base/"destination"; self.dst.mkdir()
        self.local=self.base/"journal"; self.local.mkdir()
        self.data=self.src/"project"; self.data.mkdir()
        (self.data/"compose.yaml").write_text("services: {}\n")
        (self.data/"empty").write_bytes(b"")
        (self.data/"sub").mkdir()
        (self.data/"sub"/"binary").write_bytes(bytes(range(256))*9500)
        (self.data/"empty dir").mkdir()
        self.calls=[]
        self.source=self.runner(self.src,"1"*64,"source")
        self.target=self.runner(self.dst,"2"*64,"target")
    def runner(self,home,identity,name):
        # Test-only override of endpoint account identity and home. No
        # production environment-variable override exists in the helper.
        script=m.REMOTE_SCRIPT.replace("def home():","def home(): return "+repr(str(home))+"\ndef _original_home():",1).replace("def identity():","def identity(): return "+repr(identity)+"\ndef _original_identity():",1)
        script=script.replace("platform.node()[:128]",repr(name))
        def run(cmd,data,timeout):
            self.assertEqual(cmd,m.COMMAND)
            request=json.loads(data)
            self.calls.append((name,request["op"]))
            proc=subprocess.run([sys.executable,"-c",script],input=data,capture_output=True,timeout=timeout)
            return proc.returncode,proc.stdout.decode(),proc.stderr.decode()
        return run
    def plan(self,roots=None):
        return m.preview(self.source,self.target,roots or [str(self.data)],SS,TS,SID,TID,lambda:True,now=NOW)
    def execute(self,p,source=None,target=None,active=lambda:True,now=NOW):
        return m.execute(p,self.local,source or self.source,target or self.target,active,now=now)
    def stage(self,p): return self.dst/"ServerHarbor-migrations"/p["id"]
    def staged_file(self,p,source): return self.stage(p)/"files"/str(source).lstrip("/")
    def test_preview_is_read_only(self):
        p=self.plan()
        self.assertEqual(set(op for _,op in self.calls),{"probe","inventory"})
        self.assertFalse((self.dst/"ServerHarbor-migrations").exists())
        self.assertEqual(len(p["entries"]),6)
        self.assertGreater(p["total"],m.CHUNK)
    def test_full_transfer_binary_empty_dirs_and_checksums(self):
        p=self.plan(); row=self.execute(p)
        self.assertEqual(row["status"],"verified",row)
        self.assertEqual(row["copied"],p["total"])
        for e in p["entries"]:
            f=self.staged_file(p,Path(e["path"]))
            if e["kind"]=="dir": self.assertTrue(f.is_dir())
            else:
                self.assertEqual(m.digest(f.read_bytes()),e["sha256"])
                self.assertEqual(f.stat().st_mode&0o777,0o600)
        self.assertTrue((self.stage(p)/"complete.json").is_file())
        self.assertEqual(list((self.stage(p)/"parts").iterdir()),[])
        self.assertTrue((self.data/"compose.yaml").exists())
        self.assertEqual(m.load_journal(self.local,SID,SS)[0]["status"],"verified")
    def test_source_change_before_copy_blocks_without_target_creation(self):
        p=self.plan(); (self.data/"compose.yaml").write_text("changed")
        row=self.execute(p)
        self.assertEqual(row["status"],"blocked")
        self.assertFalse(self.stage(p).exists())
    def test_source_symlink_refused(self):
        (self.data/"link").symlink_to(self.data/"compose.yaml")
        with self.assertRaises(HarborError): self.plan()
    def test_symlink_parent_refused(self):
        link=self.src/"alias"; link.symlink_to(self.data,target_is_directory=True)
        with self.assertRaises(HarborError): self.plan([str(link/"compose.yaml")])
    def test_special_file_refused_without_hanging(self):
        os.mkfifo(self.data/"fifo")
        with self.assertRaises(HarborError): self.plan()
    def test_target_stage_collision_never_overwritten(self):
        p=self.plan()
        self.stage(p).mkdir(parents=True,mode=0o700)
        (self.stage(p)/"existing").write_text("keep")
        os.chmod(self.stage(p).parent,0o700)
        row=self.execute(p)
        self.assertEqual(row["status"],"incomplete")
        self.assertEqual((self.stage(p)/"existing").read_text(),"keep")
    def test_target_base_symlink_refused(self):
        p=self.plan()
        other=self.base/"elsewhere"; other.mkdir()
        (self.dst/"ServerHarbor-migrations").symlink_to(other,target_is_directory=True)
        row=self.execute(p)
        self.assertEqual(row["status"],"incomplete")
        self.assertFalse(any(other.iterdir()))
    def test_no_retry_after_uncertain_write(self):
        p=self.plan()
        def lost(cmd,data,timeout):
            result=self.target(cmd,data,timeout)
            if json.loads(data)["op"]=="write": raise HarborError("SSH lost")
            return result
        row=self.execute(p,target=lost)
        self.assertEqual(row["status"],"incomplete")
        self.assertEqual(sum(op=="write" for role,op in self.calls if role=="target"),1)
        self.assertFalse((self.stage(p)/"complete.json").exists())
        with self.assertRaises(HarborError): self.execute(p)
    def test_source_change_mid_transfer_incomplete(self):
        p=self.plan()
        changed=False
        def change(cmd,data,timeout):
            nonlocal changed
            result=self.target(cmd,data,timeout)
            if json.loads(data)["op"]=="write" and not changed:
                changed=True; (self.data/"compose.yaml").write_text("new config")
            return result
        row=self.execute(p,target=change)
        self.assertEqual(row["status"],"incomplete")
        self.assertFalse((self.stage(p)/"complete.json").exists())
    def test_destination_tamper_detected_at_final_verification(self):
        p=self.plan()
        def tamper(cmd,data,timeout):
            if json.loads(data)["op"]=="finish": self.staged_file(p,self.data/"compose.yaml").write_text("tampered")
            return self.target(cmd,data,timeout)
        row=self.execute(p,target=tamper)
        self.assertEqual(row["status"],"incomplete")
        self.assertFalse((self.stage(p)/"complete.json").exists())
    def test_extra_destination_path_detected(self):
        p=self.plan()
        def tamper(cmd,data,timeout):
            if json.loads(data)["op"]=="finish": (self.stage(p)/"files"/"unexpected").write_text("extra")
            return self.target(cmd,data,timeout)
        self.assertEqual(self.execute(p,target=tamper)["status"],"incomplete")
    def test_cancel_before_stage_no_writes(self):
        p=self.plan(); stage_calls=0
        def active():
            nonlocal stage_calls
            stage_calls+=1
            return stage_calls<3
        row=self.execute(p,active=active)
        self.assertEqual(row["status"],"stopped")
        self.assertFalse(self.stage(p).exists())
    def test_stale_plan_refused_before_any_remote_request(self):
        p=self.plan(); calls=len(self.calls)
        with self.assertRaises(HarborError): self.execute(p,now=NOW+m.PLAN_AGE+1)
        self.assertEqual(len(self.calls),calls)
    def test_same_machine_alias_refused(self):
        target=self.runner(self.dst,"1"*64,"othername")
        with self.assertRaises(HarborError): m.preview(self.source,target,[str(self.data)],SS,TS,SID,TID,lambda:True,now=NOW)
    def test_oversized_file_refused(self):
        with open(self.data/"too-big","wb") as f: f.truncate(m.MAX_FILE+1)
        with self.assertRaises(HarborError): self.plan()
    def test_journal_failure_prevents_any_remote_mutation(self):
        p=self.plan(); before=len(self.calls)
        with patch("serverharbor.migration.save_journal",side_effect=OSError("disk full")):
            with self.assertRaises(OSError): self.execute(p)
        self.assertEqual(len(self.calls),before)
    def test_independent_scope_history(self):
        p=self.plan(); self.execute(p)
        self.assertEqual(m.load_journal(self.local,SID,"e"*64),[])

class DiscoveryTests(unittest.TestCase):
    def test_inspection_only_calls_read_only_probe(self):
        calls=[]
        def runner(name,id):
            def run(_cmd,data,_timeout):
                calls.append((name,json.loads(data)["op"]))
                return 0,json.dumps({"ok":True,"result":fixture_probe(name,id)}),""
            return run
        r=m.inspect(runner("source","1"*64),runner("target","2"*64),SS,TS,SID,TID,lambda:True)
        self.assertEqual(calls,[("source","probe"),("target","probe")])
        self.assertEqual(r["source_id"],SID)
    def test_compose_suggestions_refuse_sensitive_or_relative(self):
        paths=m.compose_paths({"files":"/srv/compose.yaml, /srv/.env, relative.yml, /srv/compose.yaml, /srv/other.yml"})
        self.assertEqual(paths,["/srv/compose.yaml","/srv/other.yml"])
    def test_import_version_is_set_before_appearance_import(self):
        code=(Path(__file__).resolve().parents[1]/"serverharbor/app.py").read_text()
        self.assertLess(code.index('gi.require_version("Adw","1")'),code.index("from .appearance_ui import AppearanceMixin"))
    def test_same_scope_rejected(self):
        with self.assertRaises(HarborError): m.validate_pair_ids(SS,SS,SID,TID)
    def test_migration_pro_gate_and_no_plaintext_local_file_content(self):
        code=(Path(__file__).resolve().parents[1]/"serverharbor/migration_ui.py").read_text()
        self.assertIn("self.management_guard(pro=True)",code)
        self.assertIn("self.migration_scope(p)!=scope",code)
        self.assertIn("password=pw,input_bytes=data",code)
