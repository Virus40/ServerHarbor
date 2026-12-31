import ast
import base64
import json
import os
import shlex
import tempfile
import unittest
from pathlib import Path
from serverharbor.core import Server, Store, HarborError, AuthenticationError, capture, is_admin_password_command
from serverharbor.management import *

class Editions(unittest.TestCase):
    def test_limit_edit_delete_and_pro(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(d); a,b,c=[Server.new(n,n+".lan","username") for n in ("one","two","three")]
            st.upsert(a); st.upsert(b)
            with self.assertRaises(HarborError): st.upsert(c)
            self.assertEqual(st.load(),[a,b])
            renamed=Server.from_connection("Renamed",a.destination,previous=a)
            st.upsert(renamed,a)
            self.assertEqual(st.load(),[renamed,b])
            self.assertEqual(st.upsert(c,limit=None),[renamed,b,c])
            with self.assertRaises(HarborError): st.upsert(Server.new("Fourth","four.lan","username"))
            self.assertEqual(st.delete(c),[renamed,b])
            st.delete(b); self.assertEqual(st.upsert(c),[renamed,c])
    def test_legacy_profiles_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            st=Store(d); rows=[Server.new(str(i),f"box{i}.lan","user") for i in range(7)]
            st.save(rows); self.assertEqual(st.load(),rows)
            edited=Server.from_connection("new",rows[0].destination,previous=rows[0])
            self.assertEqual(len(st.upsert(edited,rows[0])),7)
    def test_paid_guards_before_any_command(self):
        def forbidden(*args): self.fail("Pro operation dispatched in Free")
        with self.assertRaises(HarborError): deploy_compose(False,"test","services: {}",forbidden)
        with self.assertRaises(HarborError): deploy_packages(False,["curl"],forbidden)
        with self.assertRaises(HarborError): check_container_updates(False,forbidden)

class Terminal(unittest.TestCase):
    def test_interactive_args(self):
        p=Server.new("Server","server.lan","user",2222)
        args=terminal_args(p,"/tmp/known hosts")
        self.assertIn("-tt",args); self.assertNotIn("-T",args)
        self.assertEqual(args[-2:],["--","user@server.lan"])
        for v in ["StrictHostKeyChecking=yes","BatchMode=no","KbdInteractiveAuthentication=yes","PasswordAuthentication=yes","ForwardAgent=no","ClearAllForwardings=yes"]:
            self.assertIn(v,args)
        self.assertNotIn("BatchMode=yes",args); self.assertNotIn("PreferredAuthentications=publickey",args)
        self.assertIn("2222",args)
    def test_hostkey_path_control_char_rejected(self):
        with self.assertRaises(HarborError): terminal_args(Server.new("Server","box","user"),"/tmp/a\n")

def local(command,data=None,env=None):
    return capture(["sh","-c",command],timeout=15,input_bytes=data,env=env)

class Files(unittest.TestCase):
    def test_roundtrip_binary_full_limit(self):
        with tempfile.TemporaryDirectory() as d:
            path=child_path(d,"test file; '$'.bin")
            data=bytes(range(256))*(TRANSFER_LIMIT//256)
            self.assertEqual(local(file_command("upload",path),data)[0],0)
            self.assertEqual(decode_download(local(file_command("download",path))),data)
            directory,rows=parse_files(local(file_command("list",d)))
            self.assertEqual(directory,d); self.assertEqual(rows[0]["size"],TRANSFER_LIMIT)
            self.assertEqual(rows[0]["name"],os.path.basename(path))
            self.assertNotEqual(local(file_command("upload",path),b"new")[0],0)
            self.assertEqual(Path(path).read_bytes(),data)
    def test_empty_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path=child_path(d,"empty")
            self.assertEqual(local(file_command("upload",path),b"")[0],0)
            self.assertEqual(decode_download(local(file_command("download",path))),b"")
    def test_new_folder_and_listing(self):
        with tempfile.TemporaryDirectory() as d:
            path=child_path(d,"my folder")
            self.assertEqual(local(file_command("mkdir",path))[0],0)
            self.assertEqual(parse_files(local(file_command("list",d)))[1][0]["kind"],"directory")
    def test_no_leaf_symlink_transfer(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"secret"; target.write_text("private")
            link=Path(d)/"link"; link.symlink_to(target)
            self.assertNotEqual(local(file_command("download",str(link)))[0],0)
            self.assertNotEqual(local(file_command("upload",str(link)),b"x")[0],0)
            self.assertEqual(target.read_text(),"private")
    def test_oversized_and_nonregular_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"big"; p.write_bytes(b"x"*(TRANSFER_LIMIT+1))
            self.assertNotEqual(local(file_command("download",str(p)))[0],0)
            self.assertNotEqual(local(file_command("download",d))[0],0)
            with self.assertRaises(HarborError): read_local(p)
            with self.assertRaises(HarborError): capture(["cat"],input_bytes=b"x"*(TRANSFER_LIMIT+1))
    def test_path_validation(self):
        for path in ["abc","~user","/tmp/a\n","/tmp/a\x00","/tmp/\udfff"]:
            with self.subTest(path=repr(path)),self.assertRaises(HarborError): file_command("list",path)
        for name in ["","..","a/b","abc\n"]:
            with self.assertRaises(HarborError): child_path("/tmp",name)
        with self.assertRaises(HarborError): file_command("upload","~")
        with self.assertRaises(HarborError): file_command("rm","/tmp/a")
    def test_bounded_output_invalid(self):
        for s in ["not json",'{"path":"/tmp","entries":[{"kind":"other"}]}']:
            with self.assertRaises(HarborError): parse_files((0,s,""))
        with self.assertRaises(HarborError): decode_download((0,"!!!!",""))
    def test_full_duplex_pipe(self):
        # Child writes more than the OS pipe buffer before reading stdin.
        import sys
        data=b"z"*1000000
        code,out,err=capture([sys.executable,"-c","import sys; sys.stdout.write('x'*1000000); sys.stdout.flush(); print(len(sys.stdin.buffer.read()))"],input_bytes=data,timeout=10)
        self.assertEqual(code,0,err); self.assertTrue(out.endswith("1000000\n"))

class Compose(unittest.TestCase):
    def test_names_and_yaml(self):
        self.assertEqual(project_name("web-1"),"serverharbor-web-1")
        for n in ["","--flag","test;id","Name","a"*33,"../path"]:
            with self.assertRaises(HarborError): project_name(n)
        for y in [""," ","a"*(COMPOSE_LIMIT+1)]:
            with self.assertRaises(HarborError): compose_stage("web",y)
    def test_stage_keeps_previous_yaml(self):
        with tempfile.TemporaryDirectory() as d:
            env=dict(os.environ,HOME=d)
            cmd,data=compose_stage("web",COMPOSE_EXAMPLE)
            p1=Path(checked(local(cmd,data,env)).strip())
            p2=Path(checked(local(cmd,b"services: {}",env)).strip())
            self.assertNotEqual(p1,p2); self.assertEqual(p1.read_bytes(),data)
            self.assertEqual(p2.read_bytes(),b"services: {}")
            self.assertEqual(p1.stat().st_mode&0o777,0o600)
    def test_shell_quoting_and_sudo(self):
        path="/home/user/stage; test/compose.yaml"
        args=shlex.split(compose_command("web",path,"validate"))
        self.assertEqual(args,["LC_ALL=C","docker","compose","--project-name","serverharbor-web","--file",path,"config","--quiet"])
        self.assertTrue(is_admin_password_command(compose_command("web",path,"deploy",True,True)))
    def test_validate_before_deploy(self):
        calls=[]
        def run(cmd,data,timeout,admin):
            calls.append((cmd,data,admin))
            if len(calls)==1: return 0,"/tmp/stage/compose.yaml\n",""
            if len(calls)==2: return 0,"",""
            return 0,"started",""
        result=deploy_compose(True,"web",COMPOSE_EXAMPLE,run,True,True)
        self.assertEqual(result[0],0); self.assertEqual(len(calls),3)
        self.assertEqual(calls[0][1],COMPOSE_EXAMPLE.encode()); self.assertFalse(calls[0][2])
        self.assertIn("config --quiet",calls[1][0]); self.assertIn("up -d",calls[2][0])
        self.assertIsNone(calls[1][1]); self.assertIsNone(calls[2][1])
    def test_validation_failure_stops(self):
        calls=[]
        def run(cmd,data,timeout,admin):
            calls.append(cmd)
            return (0,"/tmp/stage/compose.yaml\n","") if len(calls)==1 else (1,"","invalid YAML")
        with self.assertRaises(RemoteCommandError): deploy_compose(True,"web",COMPOSE_EXAMPLE,run)
        self.assertEqual(len(calls),2); self.assertNotIn("up -d",calls[-1])

class Packages(unittest.TestCase):
    def test_apt_parse(self):
        rows=parse_packages((0,"Listing...\ncurl/noble-updates,noble-security 8.5.0-1 amd64 [upgradable from: 8.5.0-0]\npython3/noble 3.12 all [upgradable from: 3.11]\n","WARNING"))
        self.assertEqual(rows,[("curl","8.5.0-1","amd64","8.5.0-0"),("python3","3.12","all","3.11")])
        self.assertEqual(parse_packages((0,"Listing...\n","")),[])
    def test_apt_errors(self):
        with self.assertRaises(HarborError): parse_packages((127,"","apt: command not found"))
        with self.assertRaises(HarborError): parse_packages((0,"unexpected output",""))
    def test_apt_no_remove_and_validation(self):
        cmd=shlex.split(package_command(["curl","curl","libssl3:amd64"],True))
        self.assertEqual(cmd,["LC_ALL=C","apt-get","--no-remove","--only-upgrade","-s","install","--","curl","libssl3:amd64"])
        self.assertTrue(is_admin_password_command(package_command(["curl"],False,True,True)))
        for names in [[],["--allow-remove-essential"],["a;id"],["a=1"],["x"]*51+[f"pkg{i}" for i in range(51)]]:
            with self.assertRaises(HarborError): package_command(names,False)
    def test_preview_failure_stops_install(self):
        calls=[]
        def fail(*args): calls.append(args); return 100,"","conflict"
        with self.assertRaises(RemoteCommandError): deploy_packages(True,["curl"],fail)
        self.assertEqual(len(calls),1); self.assertIn("-s",calls[0][0])
    def test_apply_follows_simulation(self):
        calls=[]
        def run(*args): calls.append(args); return 0,"OK",""
        self.assertEqual(deploy_packages(True,["curl"],run,True)[0],0)
        self.assertIn("-s",calls[0][0]); self.assertIn("-y",calls[1][0]); self.assertTrue(calls[1][3])

class Updates(unittest.TestCase):
    def test_digest_match_and_review(self):
        a="sha256:"+"a"*64; b="sha256:"+"b"*64
        self.assertEqual(digest_status(["repo@"+a],{"digest":a}),"Registry digest matches")
        self.assertEqual(digest_status(["repo@"+a],{"digest":b,"manifests":[{"digest":a}]}),"Registry digest matches")
        self.assertIn("review",digest_status(["repo@"+a],{"digest":b}))
        self.assertIn("Unknown",digest_status([],{"digest":b}))
        self.assertIn("Unknown",digest_status(["repo@"+a],{}))
    def test_no_pull_or_restart(self):
        a="sha256:"+"a"*64
        fixture={"ID":"123456789abc","Names":"demo","Image":"nginx:stable","Status":"Up"}
        calls=[]
        def run(cmd,*args):
            calls.append(cmd)
            if "docker ps " in cmd: return 0,json.dumps(fixture),""
            if "docker inspect " in cmd: return 0,json.dumps({"Config":{"Image":"nginx:stable"},"Image":a}),""
            if "docker image inspect " in cmd: return 0,json.dumps(["nginx@"+a]),""
            return 0,json.dumps({"digest":a}),""
        rows,total=check_container_updates(True,run)
        self.assertEqual(total,1); self.assertIn("matches",rows[0][2])
        self.assertFalse(any(" pull " in c or " restart " in c for c in calls))
    def test_manifest_cli_fallback(self):
        a="sha256:"+"a"*64
        fixture={"ID":"123456789abc","Names":"demo","Image":"nginx:stable","Status":"Up"}
        calls=[]
        def run(cmd,*args):
            calls.append(cmd)
            if "docker ps " in cmd: return 0,json.dumps(fixture),""
            if "docker inspect " in cmd: return 0,json.dumps({"Config":{"Image":"nginx:stable"},"Image":a}),""
            if "docker image inspect " in cmd: return 0,json.dumps(["nginx@"+a]),""
            if "docker buildx " in cmd: return 1,"","buildx unavailable"
            return 0,json.dumps([{"Descriptor":{"digest":a}}]),""
        rows,total=check_container_updates(True,run)
        self.assertIn("matches",rows[0][2]); self.assertTrue(any("manifest inspect" in c for c in calls))
    def test_auth_failure_not_swallowed(self):
        fixture={"ID":"123456789abc","Names":"demo","Image":"nginx:stable","Status":"Up"}
        def run(cmd,*args):
            if "docker ps " in cmd: return 0,json.dumps(fixture),""
            raise AuthenticationError("rejected")
        with self.assertRaises(AuthenticationError): check_container_updates(True,run)

if __name__=="__main__": unittest.main()
