"""Regression coverage for the missing content stack and failed inventory results."""
import ast
import json
import os
import shlex
import tempfile
import unittest
from pathlib import Path
from serverharbor.core import (inventory_command, inventory_failure, elevated_action,
    parse_services, parse_docker, HarborError, capture)

ROOT=Path(__file__).resolve().parents[1]

class InventoryTests(unittest.TestCase):
    def test_container_access_error_is_not_connection_error(self):
        failure=inventory_failure("containers",(1,"","permission denied while trying to connect to the Docker daemon socket"))
        self.assertEqual(failure.title,"Docker access denied")
        self.assertTrue(failure.offer_sudo)
        self.assertIn("Exit status: 1",failure.details)
        self.assertIn("permission denied",failure.details)
    def test_service_access_error(self):
        failure=inventory_failure("services",(1,"","Access denied"))
        self.assertTrue(failure.offer_sudo)
        self.assertEqual(failure.title,"systemctl access denied")
    def test_sudo_password_required(self):
        failure=inventory_failure("containers",(1,"","sudo: a password is required"),True)
        self.assertEqual(failure.title,"Administrator authorization required")
        self.assertFalse(failure.offer_sudo)
        self.assertIn("sudo -n",failure.details)
    def test_daemon_unreachable_has_distinct_guidance(self):
        failure=inventory_failure("containers",(1,"","Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"))
        self.assertEqual(failure.title,"Docker daemon is unreachable")
        self.assertFalse(failure.offer_sudo)
    def test_systemd_unavailable(self):
        failure=inventory_failure("services",(1,"","System has not been booted with systemd as init system (PID 1). Failed to connect to bus: Host is down"))
        self.assertEqual(failure.title,"System service manager is unavailable")
        self.assertFalse(failure.offer_sudo)
    def test_missing_binary(self):
        failure=inventory_failure("containers",(127,"","docker: command not found"))
        self.assertEqual(failure.title,"Docker is unavailable")
        self.assertIn("PATH",failure.guidance)
    def test_empty_failure_includes_code_and_command(self):
        failure=inventory_failure("services",(2,"",""))
        self.assertIn("Exit status: 2",failure.details)
        self.assertIn("systemctl list-units",failure.details)
        self.assertIn("No output",failure.details)
    def test_parse_failure_preserves_output(self):
        failure=inventory_failure("containers",(0,"unexpected response",""),parse_error="Invalid Docker JSON")
        self.assertIn("Parser: Invalid Docker JSON",failure.details)
        self.assertIn("unexpected response",failure.details)
        self.assertFalse(failure.offer_sudo)
    def test_stdout_and_stderr_are_preserved(self):
        failure=inventory_failure("services",(5,"partial response","diagnostic"))
        self.assertIn("Standard error:\ndiagnostic",failure.details)
        self.assertIn("Standard output:\npartial response",failure.details)
    def test_details_are_bounded(self):
        failure=inventory_failure("services",(1,"x"*25000,"y"*25000))
        self.assertLess(len(failure.details),19000)
    def test_inventory_arguments_and_sudo(self):
        plain=shlex.split(inventory_command("containers"))
        self.assertEqual(plain,["LC_ALL=C","docker","ps","-a","--format","{{json .}}"])
        sudo=shlex.split(inventory_command("containers",True))
        self.assertEqual(sudo,["LC_ALL=C","sudo","-n","--","docker","ps","-a","--format","{{json .}}"])
        service=shlex.split(inventory_command("services"))
        self.assertIn("--no-pager",service)
        self.assertIn("--no-legend",service)
        with self.assertRaises(HarborError): inventory_command("arbitrary shell",True)
    def test_elevated_commands_allowlisted(self):
        self.assertEqual(shlex.split(elevated_action("containers","restart","abcdef123456")),
                         ["LC_ALL=C","sudo","-n","--","docker","restart","abcdef123456"])
        self.assertIn("journalctl",elevated_action("services","logs","ssh.service"))
        for kind,action,identifier in [("containers","delete","abcdef123456"),("containers","restart","x;id"),("services","restart","x;id.service"),("command","run","id")]:
            with self.subTest(kind=kind,action=action,identifier=identifier),self.assertRaises(HarborError):
                elevated_action(kind,action,identifier)
    def test_systemd_failed_marker(self):
        result=parse_services("● example.service loaded failed failed Example daemon\nssh.service loaded active running SSH")
        self.assertEqual([r["name"] for r in result],["example.service","ssh.service"])
    def test_empty_valid_inventory(self):
        self.assertEqual(parse_services(""),[])
        self.assertEqual(parse_docker(""),[])
    def test_docker_format_real_shell_mock(self):
        # Execute the inventory command against a harmless local fixture binary,
        # checking the SSH-shell quoting and argument boundaries.
        with tempfile.TemporaryDirectory() as d:
            exe=Path(d)/"docker"
            fixture={"ID":"123456789abc","Names":"example","Image":"fixture","Status":"Up 1 hour","State":"running","Ports":""}
            exe.write_text("#!/bin/sh\n[ \"$1\" = ps ] && [ \"$2\" = -a ] && [ \"$3\" = --format ] && [ \"$4\" = '{{json .}}' ] || exit 21\nprintf '%s\\n' "+shlex.quote(json.dumps(fixture))+"\n")
            exe.chmod(0o700)
            code,out,err=capture(["sh","-c",inventory_command("containers")],env=dict(os.environ,PATH=d+":"+os.environ["PATH"]))
            self.assertEqual(code,0,err); self.assertEqual(parse_docker(out)[0]["name"],"example")

class LayoutRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree=ast.parse((ROOT/"serverharbor"/"app.py").read_text())
        cls.window=next(x for x in cls.tree.body if isinstance(x,ast.ClassDef) and x.name=="Window")
        cls.init=next(x for x in cls.window.body if isinstance(x,ast.FunctionDef) and x.name=="__init__")
    def test_stack_mounted_in_main_layout_before_footer(self):
        statements=[ast.unparse(x) for x in self.init.body]
        mount=[i for i,s in enumerate(statements) if s=="main.append(self.stack)"]
        self.assertEqual(len(mount),1,"Gtk.Stack must actually be attached to main! A switcher alone displays no pages.")
        footer=next(i for i,s in enumerate(statements) if s=="main.append(self.bottom)")
        self.assertLess(mount[0],footer)
    def test_all_fifteen_content_pages_are_registered_before_mount(self):
        mount=next(x for x in self.init.body if ast.unparse(x)=="main.append(self.stack)")
        pages={}
        for node in ast.walk(self.init):
            if isinstance(node,ast.Call) and ast.unparse(node.func)=="self.stack.add_titled":
                pages[ast.literal_eval(node.args[1])]=node.lineno
        self.assertEqual(set(pages),{"overview","services","containers","command","setup","history","terminal","files","compose","updates","guard","time_machine","recovery","migration","assistant"})
        self.assertTrue(all(line<mount.lineno for line in pages.values()))
    def test_smoke_cli_and_actual_mapping_check_present(self):
        code=ast.unparse(self.tree)
        for fragment in ("--ui-smoke-test","window.stack.get_parent()","child.get_mapped()","child.get_width()","panel.get_height()","expected not in list(labels(panel))"):
            self.assertIn(fragment,code)
    def test_inventory_error_has_copyable_details_and_retry(self):
        method=next(x for x in self.window.body if isinstance(x,ast.FunctionDef) and x.name=="render_inventory_error")
        code=ast.unparse(method)
        self.assertIn("Gtk.TextView",code)
        self.assertIn("failure.details",code)
        self.assertIn("Retry with sudo -n",code)
        self.assertIn("self.status.set_text('Connected')",code)
