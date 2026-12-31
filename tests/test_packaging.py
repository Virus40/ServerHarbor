import ast
import json
import shutil
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from serverharbor import APP_ID, __version__
ROOT=Path(__file__).resolve().parents[1]

class PackagingTests(unittest.TestCase):
    def test_python_syntax(self):
        for p in (ROOT/"serverharbor").glob("*.py"): ast.parse(p.read_text(),filename=str(p))
    def test_metadata(self):
        root=ET.parse(ROOT/"data"/(APP_ID+".metainfo.xml")).getroot()
        self.assertEqual(root.findtext("id"),APP_ID)
        self.assertEqual(root.findtext("launchable"),APP_ID+".desktop")
        self.assertEqual(root.find("releases/release").get("version"),__version__)
    def test_icon(self):
        root=ET.parse(ROOT/"data"/(APP_ID+".svg")).getroot()
        self.assertEqual(root.get("viewBox"),"0 0 128 128")
    def test_manifest_consistency_and_permissions(self):
        data=json.loads((ROOT/(APP_ID+".local.json")).read_text())
        self.assertEqual(data["app-id"],APP_ID)
        self.assertEqual(data["command"],"serverharbor")
        self.assertEqual(set(data["finish-args"]),{"--share=ipc","--share=network","--socket=wayland","--socket=fallback-x11","--socket=ssh-auth","--device=dri","--talk-name=org.freedesktop.secrets"})
        self.assertNotIn("--filesystem=host",data["finish-args"])
        self.assertNotIn("--talk-name=org.freedesktop.Flatpak",data["finish-args"])
    @unittest.skipUnless(shutil.which("desktop-file-validate"),"desktop-file-validate missing")
    def test_desktop_file(self):
        p=subprocess.run(["desktop-file-validate",str(ROOT/"data"/(APP_ID+".desktop"))],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stdout+p.stderr)
    @unittest.skipUnless(shutil.which("bash"),"bash missing")
    def test_build_script_syntax(self):
        p=subprocess.run(["bash","-n",str(ROOT/"scripts"/"build-local-flatpak.sh")],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stdout+p.stderr)
