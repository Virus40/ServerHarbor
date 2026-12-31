import copy
import json
import tempfile
import unittest
from pathlib import Path
from serverharbor.core import HarborError, Snapshot, Disk, Store, Server
from serverharbor.dashboard import default_layout, save_layout
from serverharbor.dashboard_model import *

class DashboardDocuments(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.d=default_document()
    def test_default_valid(self): self.assertEqual(validate_document(self.d),self.d)
    def test_default_visibility(self): self.assertEqual([c["id"] for c,*_ in packed_cards(self.d)],["cpu","memory","root","uptime","load","filesystems"])
    def test_legacy_migration(self):
        old=default_layout(); old["columns"]=2; old["hidden"]=["cpu"]; old["order"].reverse()
        save_layout(self.root,True,old); d=dashboard_for(self.root,True)
        self.assertEqual([c["id"] for c in d["cards"]],old["order"])
        self.assertEqual(d["columns"],2); self.assertTrue(d["cards"][-1]["hidden"])
    def test_save_and_load(self):
        self.d["columns"]=4; save_dashboard(self.root,True,self.d)
        self.assertEqual(dashboard_for(self.root,True),self.d)
    def test_per_profile(self):
        self.d["columns"]=2; save_dashboard(self.root,True,self.d)
        override=copy.deepcopy(self.d); override["columns"]=1
        save_dashboard(self.root,True,override,"server_a")
        self.assertEqual(dashboard_for(self.root,True,"server_a"),override)
        self.assertEqual(dashboard_for(self.root,True,"server_b"),self.d)
        self.assertTrue(has_override(self.root,"server_a"))
    def test_clear_override(self):
        save_dashboard(self.root,True,self.d,"server_a")
        clear_override(self.root,True,"server_a")
        self.assertFalse(has_override(self.root,"server_a"))
    def test_downgrade_retains_document(self):
        self.d["columns"]=4; save_dashboard(self.root,True,self.d,"server_a")
        self.assertEqual(dashboard_for(self.root,False,"server_a"),default_document())
        self.assertEqual(dashboard_for(self.root,True,"server_a"),self.d)
    def test_free_cannot_save(self):
        with self.assertRaises(HarborError): save_dashboard(self.root,False,self.d)
    def test_free_cannot_clear(self):
        with self.assertRaises(HarborError): clear_override(self.root,False,"server_a")
    def test_profile_path_traversal(self):
        with self.assertRaises(HarborError): save_dashboard(self.root,True,self.d,"../../outside")
    def test_invalid_document_fallback(self):
        path_for(self.root).write_text("not JSON")
        self.assertEqual(dashboard_for(self.root,True),default_document())
    def test_invalid_override_fallback(self):
        self.d["columns"]=2; save_dashboard(self.root,True,self.d); p=path_for(self.root,"a"); p.parent.mkdir(); p.write_text("{}")
        self.assertEqual(dashboard_for(self.root,True,"a"),self.d)
    def test_oversize_fallback(self):
        path_for(self.root).write_bytes(b"x"*(MAX_BYTES+1)); self.assertEqual(dashboard_for(self.root,True),default_document())
    def test_all_deleted(self):
        self.d["cards"]=[]; save_dashboard(self.root,True,self.d)
        self.assertEqual(list(packed_cards(dashboard_for(self.root,True))),[])
    def test_all_hidden(self):
        for c in self.d["cards"]: c["hidden"]=True
        self.assertEqual(list(packed_cards(validate_document(self.d))),[])
    def test_card_limit(self):
        self.d["cards"]=[card() for _ in range(MAX_CARDS+1)]
        with self.assertRaises(HarborError): validate_document(self.d)
    def test_duplicate_id(self):
        self.d["cards"].append(copy.deepcopy(self.d["cards"][0]))
        with self.assertRaises(HarborError): validate_document(self.d)
    def test_no_css_injection_id(self):
        self.d["cards"][0]["id"]="x} window {"
        with self.assertRaises(HarborError): dashboard_css(self.d,"dashboard")
    def test_no_css_injection_color(self):
        self.d["colors"]["foreground"]="#fff; background: red"
        with self.assertRaises(HarborError): dashboard_css(self.d,"dashboard")
    def test_invalid_metric_source(self):
        self.d["cards"][0]["source"]="arbitrary shell command"
        with self.assertRaises(HarborError): validate_document(self.d)
    def test_invalid_action_target(self):
        self.d["cards"].append(card("action","https://example.invalid"))
        with self.assertRaises(HarborError): validate_document(self.d)
    def test_invalid_type(self):
        self.d["columns"]=True
        with self.assertRaises(HarborError): validate_document(self.d)
    def test_preset_palettes_valid(self):
        for name,p in PRESETS.items():
            with self.subTest(name=name):
                self.d["colors"]={k:p.get(k,"") for k in GLOBAL_COLORS}; validate_document(self.d)
    def test_css_scope(self):
        self.d["colors"]["background"]="#101827"; self.d["cards"][0]["colors"]["accent"]="#55aa77"
        css=dashboard_css(self.d,"sandbox-dashboard")
        self.assertIn(".sandbox-dashboard .sh-card-cpu progressbar progress",css)
        self.assertIn("#55aa77",css)
        self.assertTrue(all(line.startswith(".sandbox-dashboard") for line in css.splitlines()))
    def test_contrast(self):
        self.assertEqual(contrast("#ffffff"),"#000000"); self.assertEqual(contrast("#000000"),"#ffffff")
    def test_card_mutation_preserves_original(self):
        c=duplicate_card(self.d,"cpu"); c["colors"]["accent"]="#123456"
        self.assertNotEqual(c["id"],"cpu"); self.assertEqual(self.d["cards"][0]["colors"]["accent"],"")
    def test_move(self):
        self.assertTrue(move_card(self.d,"cpu",1)); self.assertEqual(self.d["cards"][1]["id"],"cpu")
        self.assertFalse(move_card(self.d,"memory",-1))
    def test_drag_reorder(self):
        self.assertTrue(drop_card(self.d,"cpu","root")); self.assertEqual(self.d["cards"][2]["id"],"cpu")
        self.assertFalse(drop_card(self.d,"missing","cpu")); self.assertFalse(drop_card(self.d,"cpu","cpu"))
    def test_pack_no_overlap(self):
        self.d["columns"]=3; self.d["cards"][0]["span"]=2; self.d["cards"][1]["span"]=2
        points=set()
        for c,x,y,span in packed_cards(self.d):
            self.assertLessEqual(x+span,3)
            for col in range(x,x+span): self.assertNotIn((y,col),points); points.add((y,col))
    def test_span_clamps_on_narrow_grid(self):
        self.d["columns"]=1; self.assertTrue(all(span==1 for c,x,y,span in packed_cards(self.d)))
    def test_note_preserved_plain_text(self):
        self.d["cards"].append(card("note",note="<b>Not markup</b> & test"))
        save_dashboard(self.root,True,self.d)
        self.assertEqual(dashboard_for(self.root,True)["cards"][-1]["note"],"<b>Not markup</b> & test")
    def test_purge_removes_profile_override_only(self):
        st=Store(self.root); p=Server.new("Example","example.invalid","admin")
        save_dashboard(self.root,True,self.d,p.id); save_dashboard(self.root,True,self.d)
        st.purge(p); self.assertFalse(path_for(self.root,p.id).exists()); self.assertTrue(path_for(self.root).exists())
    def test_new_card_types(self):
        for kind in KINDS: self.d["cards"].append(card(kind))
        self.assertEqual(validate_document(self.d),self.d)
    def test_card_title_limit(self):
        self.d["cards"][0]["title"]="a"*101
        with self.assertRaises(HarborError): validate_document(self.d)
    def test_hidden_card_not_packed(self):
        self.d["cards"][0]["hidden"]=True
        self.assertNotIn("cpu",[c["id"] for c,*_ in packed_cards(self.d)])

class DashboardData(unittest.TestCase):
    def setUp(self):
        self.s=Snapshot("example","Linux","6.8",24.5,50,1048576,2097152,90060,"0.2 0.3 0.4",
                        (Disk("/dev/x",10485760,5242880,5242880,50,"/"),Disk("/dev/y",20971520,5242880,15728640,25,"/data")))
    def test_cpu(self): self.assertEqual(metric(card(source="cpu"),self.s),("24.5%","Active time",.245))
    def test_memory_available(self): self.assertEqual(metric(card(source="memory_free"),self.s)[0],"1.0 GiB")
    def test_mount_free(self): self.assertEqual(metric(card(source="disk_free",mount="/data"),self.s)[0],"15.0 GiB")
    def test_mount_missing(self): self.assertEqual(metric(card(source="disk",mount="/missing"),self.s)[0],"Unavailable")
    def test_missing_snapshot(self): self.assertEqual(metric(card(),None)[0],"—")
    def test_uptime(self): self.assertEqual(metric(card(source="uptime"),self.s)[0],"1d 1h 1m")
    def test_all_sources(self):
        for source in SOURCES:
            with self.subTest(source=source): self.assertIsInstance(metric(card(source=source),self.s)[0],str)
    def test_history_rejects_bad_values(self):
        self.assertEqual(history_points([{"cpu":24},{"cpu":True},{"cpu":float("nan")},{"cpu":110},{},{"cpu":0}],"cpu"),[24.,0.])
    def test_history_limit(self):
        self.assertEqual(len(history_points([{"memory":32}]*100,"memory")),24)
