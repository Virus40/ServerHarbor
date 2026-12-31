import copy
import json
import os
import shlex
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from serverharbor.core import HarborError,Store,Server,capture
from serverharbor.time_machine import (
    FILE_LIMIT,TRACK_LIMIT,POINT_LIMIT,TOKEN_KEYS,tracked_path,text_bytes,digest,scope_for,machine_path,
    ok_entry,entry_bytes,load_archive,save_archive,track,add_point,delete_point,get_entry,prior_entry,
    check_drift,compare,capture_command,parse_capture,restore_request,parse_restore,perform_restore,
)

ID="a"*32
SCOPE=scope_for("admin@example.invalid",b"synthetic-host-key")
PATH="/home/admin/compose.yaml"

def example(data=b"hello\n",path=PATH,restorable=True):
    token={k:1 for k in TOKEN_KEYS}
    token.update(size=len(data),mode=0o640)
    return ok_entry(path,data,token,restorable)

class PathsAndReview(unittest.TestCase):
    def test_absolute_paths(self):
        for name in (PATH,"/etc/hosts","/etc/nginx/nginx.conf","/home/admin/my project/compose.yaml","/home/admin/Caddyfile"):
            self.assertEqual(tracked_path(name),name)
    def test_reject_unsafe_paths(self):
        for name in ("relative.yaml","~/compose.yaml","/home//compose.yaml","/home/../etc/hosts","/proc/test.conf",
                     "/sys/test.conf","/dev/test.conf","/run/test.conf","/home/.ssh/id.json","/home/.env","/home/.env.yaml",
                     "/etc/shadow","/home/key.pem","/home/a\n.conf","/home/a\x00.conf","/", "/home/"+"a"*1024+".yaml"):
            with self.subTest(name=name),self.assertRaises(HarborError): tracked_path(name)
    def test_file_text_limit(self):
        for bad in (b"\x00",b"\xff",b"\x1b",b"a"*(FILE_LIMIT+1)):
            with self.subTest(length=len(bad)),self.assertRaises(HarborError): text_bytes(bad)
        self.assertEqual(text_bytes(b""),"")
    def test_hash_validation(self):
        e=example(); e["sha256"]="0"*64
        with self.assertRaises(HarborError): entry_bytes(e)
    def test_token_size_validation(self):
        e=example(); e["token"]["size"]=0
        with self.assertRaises(HarborError): parse_capture((0,json.dumps({"version":1,"files":[e]}),""),[PATH])
    def test_diff_no_changes_and_direction(self):
        a,b=example(b"image: old\n"),example(b"image: new\n")
        diff,full=compare(a,b)
        self.assertTrue(full)
        self.assertIn("-image: old",diff); self.assertIn("+image: new",diff)
        self.assertIn("No content changes",compare(a,a)[0])
    def test_diff_preserve_no_newline_and_cr(self):
        a,b=example(b"a\r\n"),example(b"a")
        diff,full=compare(a,b)
        self.assertTrue(full)
        self.assertIn("␍",diff); self.assertIn("No newline",diff)
    def test_no_truncated_restore(self):
        a,b=example(b"a\n"*4000),example(b"b\n"*4000)
        self.assertFalse(compare(a,b)[1])
        with self.assertRaises(HarborError): restore_request(a,b)
    def test_cross_path_restore_refused(self):
        with self.assertRaises(HarborError): restore_request(example(),example(b"x",path="/home/admin/other.yaml"))
    def test_read_only_or_equal_refused(self):
        for current,saved in ((example(restorable=False),example(b"changed")),(example(),example())):
            with self.assertRaises(HarborError): restore_request(current,saved)
    def test_request_bytes_only_in_stdin(self):
        cmd,payload=restore_request(example(b"old"),example(b"unique-payload-xyz"))
        self.assertNotIn("unique-payload-xyz",cmd)
        self.assertEqual(json.loads(payload)["target_sha256"],digest(b"unique-payload-xyz"))
        self.assertEqual(shlex.split(cmd)[-1],PATH)
    def test_bad_capture_framing_no_save(self):
        for result in [(1,"",""),(0,"noise",""),(0,json.dumps({"version":1,"files":[]}),"")]:
            with self.assertRaises(HarborError): parse_capture(result,[PATH])
    def test_missing_is_error_not_empty(self):
        entry={"path":PATH,"status":"error","code":"missing"}
        self.assertEqual(parse_capture((0,json.dumps({"version":1,"files":[entry]}),""),[PATH]),[entry])
    def test_restore_unknown_outcome(self):
        for result in ((1,"","error"),(0,"bad",""),(0,'{"status":"restored","sha256":"wrong"}',""),
                       (0,'{"status":"uncertain","code":"verification_failed"}',"")):
            self.assertEqual(parse_restore(result,"a"*64)[0],"uncertain")

class LocalArchive(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=self.tmp.name
    def tearDown(self): self.tmp.cleanup()
    def add(self,data=b"hello\n",label="Before update",pro=True):
        return add_point(self.root,ID,SCOPE,label,[example(data)],pro=pro)
    def load(self): return load_archive(self.root,ID,SCOPE)
    def test_pro_required_for_writes(self):
        with self.assertRaises(HarborError): self.add(pro=False)
        with self.assertRaises(HarborError): track(self.root,ID,SCOPE,PATH,pro=False)
        self.assertFalse(machine_path(self.root,ID).exists())
    def test_track_dedupe_and_limit(self):
        track(self.root,ID,SCOPE,PATH,pro=True)
        track(self.root,ID,SCOPE,PATH,pro=True)
        for i in range(TRACK_LIMIT-1): track(self.root,ID,SCOPE,f"/home/admin/{i}.conf",pro=True)
        self.assertEqual(len(self.load()["tracked"]),TRACK_LIMIT)
        with self.assertRaises(HarborError): track(self.root,ID,SCOPE,"/home/admin/extra.conf",pro=True)
    def test_owner_only_archive_and_readback(self):
        p=self.add()
        self.assertEqual(stat.S_IMODE(machine_path(self.root,ID).stat().st_mode),0o600)
        self.assertEqual(entry_bytes(get_entry(self.load(),p["id"],PATH)),b"hello\n")
    def test_untrack_keeps_history(self):
        track(self.root,ID,SCOPE,PATH,pro=True)
        self.add()
        track(self.root,ID,SCOPE,PATH,pro=True,remove=True)
        self.assertEqual(self.load()["tracked"],[])
        self.assertEqual(len(self.load()["points"]),1)
    def test_archive_scope_isolation(self):
        self.add()
        for scope in (scope_for("root@example.invalid",b"synthetic-host-key"),
                      scope_for("admin@example.invalid",b"other-key")):
            with self.assertRaises(HarborError): load_archive(self.root,ID,scope)
        self.assertEqual(load_archive(self.root,"b"*32,SCOPE)["points"],[])
    def test_limit_does_not_evict(self):
        first=self.add()
        for i in range(POINT_LIMIT-1): self.add(label=f"Point {i}")
        with self.assertRaises(HarborError): self.add()
        self.assertEqual(self.load()["points"][0]["id"],first["id"])
        delete_point(self.root,ID,SCOPE,first["id"],pro=True)
        self.add(); self.assertEqual(len(self.load()["points"]),POINT_LIMIT)
    def test_all_error_capture_refused(self):
        with self.assertRaises(HarborError):
            add_point(self.root,ID,SCOPE,"Failure",[{"path":PATH,"status":"error","code":"missing"}],pro=True)
    def test_partial_point_records_failed_entry(self):
        other="/home/admin/absent.conf"
        p=add_point(self.root,ID,SCOPE,"Partial",[example(),{"path":other,"status":"error","code":"missing"}],pro=True)
        self.assertEqual(self.load()["points"][0],p)
    def test_prior_skips_missing_file(self):
        first=self.add(b"a")
        add_point(self.root,ID,SCOPE,"Other",[example(b"b",path="/etc/hosts")],pro=True)
        third=self.add(b"c")
        self.assertEqual(prior_entry(self.load(),third["id"],PATH)[0]["id"],first["id"])
    def test_change_check_never_saves_live_bytes(self):
        p=self.add(b"old")
        doc=self.load(); before=machine_path(self.root,ID).read_bytes()
        states=check_drift(doc,[example(b"new"),example(b"x",path="/etc/hosts")])
        self.assertEqual(states,{PATH:"Content changed","/etc/hosts":"No saved baseline"})
        self.assertEqual(machine_path(self.root,ID).read_bytes(),before)
        same=example(b"old"); same["token"]["mode"]=0o600
        self.assertEqual(check_drift(doc,[same])[PATH],"Permissions or ownership changed")
        self.assertEqual(check_drift(doc,[example(b"old")])[PATH],"Matches latest saved contents")
        self.assertEqual(check_drift(doc,[{"path":PATH,"status":"error","code":"missing"}])[PATH],"File or directory not found")
    def test_corrupt_archive_not_overwritten(self):
        self.add(); f=machine_path(self.root,ID); f.write_text("{bad\n")
        with self.assertRaises(HarborError): self.add()
        self.assertEqual(f.read_text(),"{bad\n")
    def test_bad_point_id_and_path_rejected(self):
        with self.assertRaises(HarborError): machine_path(self.root,"../../file")
        with self.assertRaises(HarborError): delete_point(self.root,ID,SCOPE,"missing",pro=True)
    def test_profile_purge_deletes_archive(self):
        s=Store(self.root); p=Server.new("Demo","example.invalid","admin")
        add_point(self.root,p.id,SCOPE,"Point",[example()],pro=True)
        s.purge(p)
        self.assertFalse(machine_path(self.root,p.id).exists())
    def test_before_restore_is_saved_before_runner_called(self):
        p=self.add(b"old")
        current=example(b"new")
        def runner(*args):
            doc=self.load(); self.assertEqual(doc["points"][-1]["kind"],"before_restore")
            self.assertEqual(entry_bytes(doc["points"][-1]["files"][0]),b"new")
            return 0,json.dumps({"status":"restored","sha256":digest(b"old")}),""
        self.assertEqual(perform_restore(self.root,ID,SCOPE,p["id"],PATH,current,runner,lambda:True)[0],"restored")
    def test_failed_backup_prevents_any_remote_write(self):
        p=self.add(b"old")
        with patch("serverharbor.time_machine.atomic_text",side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                perform_restore(self.root,ID,SCOPE,p["id"],PATH,example(b"new"),lambda *_:self.fail("must not write"),lambda:True)
    def test_expired_after_backup_no_write(self):
        p=self.add(b"old"); flags=iter([True,True,False])
        result=perform_restore(self.root,ID,SCOPE,p["id"],PATH,example(b"new"),lambda *_:self.fail("must not write"),lambda:next(flags))
        self.assertEqual(result[0],"refused")
        self.assertEqual(self.load()["points"][-1]["kind"],"before_restore")
    def test_archive_full_prevents_remote_write(self):
        p=self.add(b"old")
        for i in range(POINT_LIMIT-1): self.add(label=f"Point {i}")
        with self.assertRaises(HarborError):
            perform_restore(self.root,ID,SCOPE,p["id"],PATH,example(b"new"),lambda *_:self.fail("must not write"),lambda:True)
    def test_transport_error_does_not_retry(self):
        p=self.add(b"old"); calls=[]
        def fail(*_):
            calls.append(1); raise HarborError("network")
        result=perform_restore(self.root,ID,SCOPE,p["id"],PATH,example(b"new"),fail,lambda:True)
        self.assertEqual(result[0],"uncertain"); self.assertEqual(len(calls),1)
        self.assertEqual(len(self.load()["points"]),2)

class RealShell(unittest.TestCase):
    """Exercise the exact remote script locally, not a mocked file system."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=Path.home(),prefix="sh-time-machine-test-")
        self.root=Path(self.tmp.name); self.path=self.root/"test 'config'.yaml"
        self.path.write_bytes(b"image: old\n"); self.path.chmod(0o640)
    def tearDown(self): self.tmp.cleanup()
    def runner(self,cmd,data=None,timeout=35,_admin=False):
        return capture(["sh","-c",cmd],timeout=timeout,input_bytes=data)
    def read(self,path=None):
        path=str(path or self.path)
        return parse_capture(self.runner(capture_command([path])),[path])[0]
    def ready(self):
        old=self.read()
        if not old.get("restorable"): self.skipTest("Home filesystem supports read-only snapshots but not safe direct restore.")
        self.path.write_bytes(b"image: new\n")
        current=self.read()
        return old,current
    def test_shell_quoted_path_and_exact_capture(self):
        self.assertEqual(entry_bytes(self.read()),b"image: old\n")
        self.assertEqual(self.read()["token"]["mode"],0o640)
    def test_missing_symlink_fifo_directory_binary_and_large(self):
        missing=self.root/"missing.yaml"; link=self.root/"link.yaml"; link.symlink_to(self.path)
        fifo=self.root/"fifo.yaml"; os.mkfifo(fifo)
        directory=self.root/"directory.yaml"; directory.mkdir()
        binary=self.root/"binary.yaml"; binary.write_bytes(b"\x00")
        big=self.root/"large.yaml"; big.write_bytes(b"x"*(FILE_LIMIT+1))
        sub=self.root/"linked"; sub.symlink_to(self.root,target_is_directory=True)
        paths=[missing,link,fifo,directory,binary,big,sub/self.path.name]
        result=parse_capture(self.runner(capture_command([str(p) for p in paths])),[str(p) for p in paths])
        self.assertEqual([e["code"] for e in result],["missing","unsafe_path","unsafe_path","unsafe_path","not_text","too_large","unsafe_path"])
    def test_direct_restore_and_verified_rollback(self):
        old,current=self.ready()
        point=add_point(self.root,ID,SCOPE,"Old",[old],pro=True)
        result=perform_restore(self.root,ID,SCOPE,point["id"],str(self.path),current,self.runner,lambda:True)
        self.assertEqual(result[0],"restored",result)
        self.assertEqual(self.path.read_bytes(),b"image: old\n")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode),0o640)
        self.assertEqual(entry_bytes(result[2]["files"][0]),b"image: new\n")
        self.assertEqual(len(list(self.root.glob(".serverharbor-restore-*"))),0)
        # Actually undo the restore using the automatically saved point.
        undo=perform_restore(self.root,ID,SCOPE,result[2]["id"],str(self.path),self.read(),self.runner,lambda:True)
        self.assertEqual(undo[0],"restored"); self.assertEqual(self.path.read_bytes(),b"image: new\n")
    def test_stale_content_refused_without_overwrite(self):
        old,current=self.ready()
        cmd,payload=restore_request(current,old)
        self.path.write_bytes(b"third party change\n")
        self.assertEqual(parse_restore(self.runner(cmd,payload),old["sha256"])[0],"refused")
        self.assertEqual(self.path.read_bytes(),b"third party change\n")
    def test_identical_content_new_inode_refused(self):
        old,current=self.ready()
        cmd,payload=restore_request(current,old)
        replacement=self.root/"replacement.yaml"; replacement.write_bytes(self.path.read_bytes()); replacement.chmod(0o640)
        os.replace(replacement,self.path)
        self.assertEqual(parse_restore(self.runner(cmd,payload),old["sha256"])[0],"refused")
        self.assertEqual(self.path.read_bytes(),b"image: new\n")
    def test_symlink_swap_refused(self):
        old,current=self.ready()
        cmd,payload=restore_request(current,old)
        target=self.root/"other.yaml"; target.write_text("untouched")
        self.path.unlink(); self.path.symlink_to(target)
        self.assertEqual(parse_restore(self.runner(cmd,payload),old["sha256"])[0],"refused")
        self.assertEqual(target.read_text(),"untouched")
    def test_hardlink_and_shared_file_no_restore(self):
        link=self.root/"hard.yaml"; os.link(self.path,link)
        self.assertFalse(self.read()["restorable"])
        link.unlink()
        self.path.chmod(0o666)
        self.assertFalse(self.read()["restorable"])
    def test_xattrs_refuse_restore(self):
        try: os.setxattr(self.path,"user.test",b"example")
        except OSError: self.skipTest("Filesystem has no user xattr support")
        self.assertFalse(self.read()["restorable"])
    def test_outside_home_read_only(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            path=Path(d)/"example.conf"; path.write_text("safe text")
            e=self.read(path)
            self.assertEqual(e["status"],"ok")
            self.assertFalse(e["restorable"])

class UIWiring(unittest.TestCase):
    def test_buttons_and_pro_guard(self):
        root=Path(__file__).resolve().parents[1]/"serverharbor"
        ui=(root/"time_machine_ui.py").read_text()
        for fragment in ("def tm_restore_confirm", "self.confirm(\"Replace this configuration file?\"",
                         "perform_restore(", "self.run_management(fn,done", "pro=True",
                         "if not self.pro:", "self.tm_access(connected=True)"):
            self.assertIn(fragment,ui)
        self.assertIn("self.close_time_machine_dialog()",(root/"billing_ui.py").read_text())
        self.assertIn('self.tm_track(p,from_files=True)',(root/"management_ui.py").read_text())
