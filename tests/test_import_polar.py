import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from serverharbor.polar_billing import CONFIG_PATH

spec=importlib.util.spec_from_file_location("import_installed_polar",Path(__file__).resolve().parents[1]/"scripts"/"import-installed-polar.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class ImportPolarTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"public.json"
        self.path.write_text("unchanged")
        self.cfg=json.loads(CONFIG_PATH.read_text())
    def tearDown(self): self.tmp.cleanup()
    def run_fixture(self,cfg):
        return Mock(return_value=subprocess.CompletedProcess([],0,json.dumps(cfg),""))
    def test_import_public_configuration(self):
        run=self.run_fixture(self.cfg)
        mod.import_configuration(self.cfg["mode"],self.path,run)
        self.assertEqual(json.loads(self.path.read_text()),self.cfg)
        args=run.call_args.args[0]
        self.assertIn("/app/lib/serverharbor/serverharbor/billing_config.json",args)
    def test_wrong_environment_preserves_config(self):
        with self.assertRaises(ValueError):
            mod.import_configuration("sandbox" if self.cfg["mode"]=="live" else "live",self.path,self.run_fixture(self.cfg))
        self.assertEqual(self.path.read_text(),"unchanged")
    def test_reject_extra_secret(self):
        with self.assertRaises(ValueError):
            mod.import_configuration(self.cfg["mode"],self.path,self.run_fixture(dict(self.cfg,license_key="secret")))
        self.assertEqual(self.path.read_text(),"unchanged")

    def test_explicit_legacy_application(self):
        from serverharbor import APP_ID,LEGACY_APP_ID
        run=self.run_fixture(self.cfg)
        mod.import_configuration(self.cfg["mode"],self.path,run,source_id=LEGACY_APP_ID)
        self.assertIn(LEGACY_APP_ID,run.call_args.args[0])
        self.assertNotIn(APP_ID,run.call_args.args[0])
        with self.assertRaises(ValueError):
            mod.import_configuration(self.cfg["mode"],self.path,run,source_id="unrelated.app.ID")
