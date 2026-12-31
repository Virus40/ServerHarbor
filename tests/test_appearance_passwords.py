import ast
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from serverharbor.appearance import (DEFAULTS,GROUPS,PAGE_GROUP,normalize,load_appearance,
                                    save_appearance,appearance_css,foreground)
from serverharbor.credentials import Keyring,resolve_password,save_preference
from serverharbor.core import Server,Store,HarborError
from test_setup_credentials import FakeSecret,DUMMY

class AppearanceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def test_defaults_and_invalid_json(self):
        self.assertEqual(load_appearance(self.root),DEFAULTS)
        (self.root/"appearance.json").write_text("invalid")
        self.assertEqual(load_appearance(self.root),DEFAULTS)
    def test_restart_persists_and_reset(self):
        values={"theme":"dark","density":"compact","accent":"#AF42E1","opacity":90,"sidebar":260}
        expected=dict(values,accent="#af42e1")
        self.assertEqual(save_appearance(self.root,values),expected)
        self.assertEqual(load_appearance(self.root),expected)
        save_appearance(self.root,DEFAULTS)
        self.assertEqual(load_appearance(self.root),DEFAULTS)
    def test_invalid_types_and_css_injection(self):
        invalid={"theme":[],"density":{},"accent":"#fff; background:red","opacity":True,"sidebar":"bad"}
        self.assertEqual(normalize(invalid),DEFAULTS)
        self.assertNotIn("background:red",appearance_css(invalid))
    def test_bounds_and_opacity_not_on_text(self):
        c=normalize({"opacity":-1,"sidebar":999})
        self.assertEqual(c["opacity"],88)
        self.assertEqual(c["sidebar"],300)
        css=appearance_css(c)
        self.assertIn("alpha(@window_bg_color,0.88)",css)
        self.assertNotIn("opacity:",css)
    def test_contrast_and_safe_accent(self):
        self.assertEqual(foreground("#000000"),"#ffffff")
        self.assertEqual(foreground("#ffffff"),"#000000")
        css=appearance_css({"accent":"#0055ff"})
        self.assertIn("#0055ff",css)
        self.assertIn("color: #ffffff",css)
        self.assertIn(".sh-nav-secondary button:checked",css)
    def test_grouped_navigation_contains_every_page_once(self):
        pages=[page for pages in GROUPS.values() for page in pages]
        self.assertEqual(len(pages),15)
        self.assertEqual(len(set(pages)),15)
        self.assertEqual(set(pages),{"overview","history","services","containers","compose","updates","terminal","files","command","setup","guard","time_machine","recovery","migration","assistant"})
        self.assertEqual(PAGE_GROUP["time_machine"],"Recovery")
        for group in GROUPS:
            self.assertEqual(PAGE_GROUP[GROUPS[group][0]],group)
    def test_appearance_is_independent_of_profile_and_pro_layouts(self):
        marker=self.root/"dashboard.json"; marker.write_text("untouched")
        save_appearance(self.root,{"theme":"dark"})
        self.assertEqual(marker.read_text(),"untouched")

class RememberTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
        self.store=Store(self.t.name)
        self.p=Server.from_connection("Example server","admin@example.test")
        self.backend=FakeSecret(); self.ring=Keyring(self.backend)
    def test_new_session_retrieves_verified_saved_password(self):
        self.assertEqual(save_preference(self.ring,self.store,self.p,DUMMY,True),"Password saved • verified")
        # Simulate app restart with fresh keyring object and local store.
        new=Keyring(self.backend); store=Store(self.t.name)
        self.assertEqual(resolve_password(new,store,self.p,None),(DUMMY,"Saved password retrieved"))
        marker=(self.store.root/"remembered"/self.p.id).read_text()
        self.assertNotIn(DUMMY,marker)
    def test_session_password_takes_priority(self):
        self.store.set_remembered(self.p,True)
        with patch.object(self.ring,"lookup",side_effect=AssertionError("unexpected lookup")):
            self.assertEqual(resolve_password(self.ring,self.store,self.p,DUMMY),(DUMMY,None))
    def test_no_marker_no_lookup(self):
        with patch.object(self.ring,"lookup",side_effect=AssertionError("unexpected lookup")):
            self.assertEqual(resolve_password(self.ring,self.store,self.p,None),(None,None))
    def test_failed_lookup_does_not_suppress_next_connection(self):
        save_preference(self.ring,self.store,self.p,DUMMY,True)
        with patch.object(self.ring,"lookup",side_effect=HarborError("locked")):
            self.assertEqual(resolve_password(self.ring,self.store,self.p,None)[0],None)
        self.assertTrue(self.store.remembered(self.p))
        self.assertEqual(resolve_password(self.ring,self.store,self.p,None)[0],DUMMY)
    def test_stale_marker_missing_secret_is_visible(self):
        self.store.set_remembered(self.p,True)
        self.assertEqual(resolve_password(self.ring,self.store,self.p,None),(None,"Saved password missing — sign in again"))
    def test_lying_backend_never_sets_marker(self):
        with patch.object(self.backend,"password_store_sync",return_value=True):
            note=save_preference(self.ring,self.store,self.p,DUMMY,True)
        self.assertIn("not saved",note)
        self.assertFalse(self.store.remembered(self.p))
    def test_stale_readback_disables_old_marker(self):
        save_preference(self.ring,self.store,self.p,DUMMY,True)
        with patch.object(self.backend,"password_store_sync",return_value=True):
            self.assertIn("not saved",save_preference(self.ring,self.store,self.p,"new test password",True))
        self.assertFalse(self.store.remembered(self.p))
    def test_non_ascii_password_readback(self):
        self.ring.save(self.p,"téšt🔑")
        self.assertEqual(self.ring.lookup(self.p),"téšt🔑")
    def test_uncheck_removes_saved_secret(self):
        save_preference(self.ring,self.store,self.p,DUMMY,True)
        self.assertEqual(save_preference(self.ring,self.store,self.p,DUMMY,False),"Session-only password")
        self.assertFalse(self.store.remembered(self.p))
        self.assertIsNone(self.ring.lookup(self.p))
    def test_keyring_cleanup_failure_keeps_reuse_disabled(self):
        save_preference(self.ring,self.store,self.p,DUMMY,True)
        with patch.object(self.backend,"password_clear_sync",return_value=False):
            self.assertIn("cleanup needed",save_preference(self.ring,self.store,self.p,DUMMY,False))
        self.assertFalse(self.store.remembered(self.p))
    def test_marker_failure_not_reported_as_saved(self):
        with patch.object(self.store,"set_remembered",side_effect=OSError):
            self.assertIn("unverified",save_preference(self.ring,self.store,self.p,DUMMY,True))
    def test_unavailable_backend_is_session_only(self):
        self.assertIn("not saved",save_preference(Keyring(object()),self.store,self.p,DUMMY,True))
        self.assertFalse(self.store.remembered(self.p))
    def test_session_only_alias_rejected(self):
        class Collection:
            def get_object_path(self): return "/same"
        self.ring._gio=object()
        with patch.object(self.ring,"_collection",return_value=Collection()):
            with self.assertRaises(HarborError): self.ring._persistent_collection()
    def test_missing_default_is_not_ready(self):
        self.ring._gio=object()
        with patch.object(self.ring,"_collection",return_value=None):
            self.assertEqual(self.ring.probe()[0],"not-ready")
            with self.assertRaises(HarborError): self.ring._persistent_collection(required=True)
    def test_probe_never_looks_up_password(self):
        class Collection:
            def get_object_path(self): return "/persistent"
            def get_locked(self): return True
        self.ring._gio=object()
        with patch.object(self.ring,"_collection",side_effect=[Collection(),None]),patch.object(self.ring,"lookup",side_effect=AssertionError):
            self.assertEqual(self.ring.probe()[0],"locked")
    def test_app_wires_save_after_authentication_and_removes_lookup_suppression(self):
        code=(Path(__file__).parents[1]/"serverharbor/app.py").read_text()
        self.assertNotIn("keyring_checked",code)
        tree=ast.parse(code)
        method=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=="remote_job")
        src=ast.unparse(method)
        self.assertNotIn("save_preference(",src)
        login=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=="request_password")
        self.assertIn("first_sign_in(",ast.unparse(login))
        self.assertIn("resolve_password(",src)
        self.assertIn("self.credential_status[p.id] = note",src)
