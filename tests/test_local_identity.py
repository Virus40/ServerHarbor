"""Test local identity migration against isolated fake old/new stores."""
import importlib.util
import json
import os
import stat
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from serverharbor import APP_ID,LEGACY_APP_ID
from serverharbor.appearance import save_appearance
from serverharbor.core import HarborError,Server,Store

spec=importlib.util.spec_from_file_location("identity",Path(__file__).resolve().parents[1]/"scripts/migrate-local-identity.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class IdentityMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.src,self.dest=m.paths(Path(self.tmp.name))
        self.store=Store(self.src)
        self.profile=Server.new("Test server","test.example.invalid","admin")
        self.store.save([self.profile])
        save_appearance(self.src,{"theme":"dark","accent":"#123456","opacity":93})
        for name in ("known-hosts","remembered","history","time-machine","dashboard-layouts","intelligent-recovery","migration"):
            folder=self.src/name;folder.mkdir();(folder/"test").write_text("NOT IMPORTED")
        (self.src/"polar-sandbox.json").write_text("NOT IMPORTED")
        (self.src/"dashboard-v2.json").write_text("NOT IMPORTED")
        self.original={str(p.relative_to(self.src)):p.read_bytes() for p in self.src.rglob("*") if p.is_file()}

    def test_ids_paths_distinct(self):
        self.assertNotEqual(APP_ID,LEGACY_APP_ID)
        self.assertIn(LEGACY_APP_ID,self.src.parts)
        self.assertIn(APP_ID,self.dest.parts)

    def test_preview_does_not_write(self):
        self.assertEqual(m.migrate(self.src,self.dest),(1,True))
        self.assertFalse(self.dest.exists())

    def test_copy_allowlist_forces_manual_signin(self):
        self.assertEqual(m.migrate(self.src,self.dest,apply=True),(1,True))
        rows=Store(self.dest).load()
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0].destination,self.profile.destination)
        self.assertEqual(rows[0].id,self.profile.id)
        self.assertFalse(rows[0].auto_connect)
        self.assertFalse(Store(self.dest).trusted(rows[0]))
        self.assertFalse(Store(self.dest).remembered(rows[0]))
        self.assertEqual(set(p.name for p in self.dest.iterdir()),{"servers.json","autoconnect-disabled","appearance.json"})
        self.assertEqual(json.loads((self.dest/"appearance.json").read_text())["accent"],"#123456")
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE((self.dest/"servers.json").stat().st_mode),0o600)
        self.assertEqual(self.original,{str(p.relative_to(self.src)):p.read_bytes() for p in self.src.rglob("*") if p.is_file()})

    def test_existing_destination_is_preserved(self):
        self.dest.mkdir(parents=True)
        (self.dest/"keep").write_text("keep")
        with self.assertRaises(HarborError):m.migrate(self.src,self.dest,apply=True)
        self.assertEqual((self.dest/"keep").read_text(),"keep")

    def test_even_empty_existing_destination_refused(self):
        self.dest.mkdir(parents=True)
        with self.assertRaises(HarborError):m.migrate(self.src,self.dest,apply=True)

    def test_source_unknown_fields_refused(self):
        rows=json.loads(self.store.profiles.read_text());rows[0]["password"]="FAKE"
        self.store.profiles.write_text(json.dumps(rows))
        with self.assertRaises(HarborError):m.migrate(self.src,self.dest,apply=True)
        self.assertFalse(self.dest.exists())

    def test_duplicate_profiles_refused(self):
        rows=json.loads(self.store.profiles.read_text())
        self.store.profiles.write_text(json.dumps(rows+rows))
        with self.assertRaises(HarborError):m.migrate(self.src,self.dest,apply=True)
        self.assertFalse(self.dest.exists())

    def test_symlink_profile_refused(self):
        self.store.profiles.unlink();self.store.profiles.symlink_to(self.src/"polar-sandbox.json")
        with self.assertRaises(OSError):m.migrate(self.src,self.dest,apply=True)
        self.assertFalse(self.dest.exists())

    def test_symlink_destination_refused(self):
        self.dest.parent.mkdir(parents=True);self.dest.symlink_to(self.src,target_is_directory=True)
        with self.assertRaises(HarborError):m.migrate(self.src,self.dest,apply=True)

    def test_corrupt_preview_is_refused(self):
        self.store.profiles.write_text("{")
        with self.assertRaises(ValueError):m.migrate(self.src,self.dest,apply=True)
        self.assertFalse(self.dest.exists())

    def test_missing_appearance_and_profiles(self):
        self.store.profiles.unlink();(self.src/"appearance.json").unlink()
        self.assertEqual(m.migrate(self.src,self.dest,apply=True),(0,False))
        self.assertEqual(Store(self.dest).load(),[])

    def test_busy_apps_refused(self):
        for app in (APP_ID,LEGACY_APP_ID):
            run=Mock(return_value=subprocess.CompletedProcess([],0,"Application\n"+app+"\n",""))
            with self.assertRaises(HarborError):m.check_apps_closed(run)
        run=Mock(return_value=subprocess.CompletedProcess([],0,"Application\nother.app\n",""))
        m.check_apps_closed(run)

    def test_failed_stage_does_not_create_destination(self):
        with patch.object(m,"save_appearance",side_effect=OSError("test")):
            with self.assertRaises(OSError):m.migrate(self.src,self.dest,apply=True)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.dest.parent.glob(".serverharbor-import-*")),[])
