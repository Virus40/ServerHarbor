import http.server
import json
import os
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
from serverharbor import assistant as a
from serverharbor.core import HarborError
from serverharbor.harborguard import section

NOW=1000
DIGEST="a"*64
MODEL="animus:latest"
def fixture():
    return {
        "metrics":{"status":"ok","data":{"cpu":93.1,"memory":91.9,"disks":{"/":50,"/private/name":98},"hostname":"private-host"}},
        "services":section("services",0,"private-service.service loaded failed failed Sensitive description",now=NOW),
        "docker":section("docker",0,json.dumps({"ID":"a"*12,"Names":"private-container","Image":"private-registry/private-image",
                  "State":"running","Status":"Up 1 hour (unhealthy)","Ports":""}),now=NOW),
        "packages":{"status":"ok","data":{"secret-package":"1"}},
        "listeners":{"status":"ok","data":{"secret-address": "listening"}},
    }

def row(name=MODEL,**kw):
    return dict({"name":name,"digest":DIGEST,"size":12345,"details":{"format":"gguf"}},**kw)

class Diagnosis(unittest.TestCase):
    def setUp(self):
        self.report=a.diagnose(fixture(),NOW)
    def test_findings_prioritized_and_counts(self):
        f=self.report["facts"]
        self.assertEqual(f["findings_total"],5)
        self.assertEqual(f["services"]["failed"],1)
        self.assertEqual(f["containers"]["issues"],1)
        rows=self.report["findings"]
        self.assertEqual([x["level"] for x in rows],["critical"]*3+["warning"]*2)
        self.assertEqual([x["alias"] for x in rows],["F01","F02","F03","F04","F05"])
    def test_private_machine_metadata_not_in_prompt(self):
        prompt=a.make_prompt(self.report,"General health",now=NOW)
        for text in ("private-service","private-container","private-registry","/private/name","private-host",
                     "secret-package","secret-address","Sensitive description","a"*12):
            self.assertNotIn(text,prompt)
        self.assertIn("F01",prompt)
        self.assertIn("98% used.",prompt)
        self.assertIn("private-service",json.dumps(self.report["findings"]))
    def test_health_is_not_assumed_from_missing_inventory(self):
        report=a.diagnose({"docker":{"status":"inaccessible","data":{"ignored":[]}}},NOW)
        self.assertEqual(report["facts"]["coverage"],{"metrics":"unavailable","services":"unavailable","docker":"inaccessible"})
        self.assertEqual(report["facts"]["containers"],{})
        self.assertEqual(report["findings"],[])
    def test_partial_metrics_retains_warning(self):
        r=fixture(); r["metrics"]["status"]="partial"
        self.assertEqual(a.diagnose(r,NOW)["facts"]["coverage"]["metrics"],"partial")
        self.assertEqual(a.diagnose(r,NOW)["facts"]["findings_total"],5)
    def test_bounded_findings_and_omitted_count(self):
        r=fixture(); r["services"]["data"]={f"x{i}":["loaded","failed","failed"] for i in range(100)}
        report=a.diagnose(r,NOW)
        self.assertEqual(len(report["findings"]),a.MAX_FINDINGS)
        self.assertEqual(report["facts"]["findings_omitted"],104-a.MAX_FINDINGS)
        a.make_prompt(report,"Services",now=NOW)
    def test_exited_zero_not_flagged(self):
        r=fixture(); r["docker"]["data"]={"one":["a"*12,"image","exited","exited"]}
        self.assertEqual(a.diagnose(r,NOW)["facts"]["containers"]["issues"],0)
    def test_failed_exit_is_normalized(self):
        r=fixture(); r["docker"]["data"]={"one":["a"*12,"image","exited","failed exit 137"]}
        result=a.diagnose(r,NOW)
        self.assertIn("nonzero_exit",a.make_prompt(result,"Containers",now=NOW))
    def test_question_and_log_only_opt_in_and_scrubbed(self):
        prompt=a.make_prompt(self.report,"Log explanation","what happened?",
            "Authorization: Bearer SENSITIVE_TOKEN\npassword='secret value'\n"
            "https://name:secret@host\n-----BEGIN PRIVATE KEY-----\nSECRET_KEY\n-----END PRIVATE KEY-----\n"
            "error occurred\x1b",now=NOW)
        for value in ("SENSITIVE_TOKEN","secret value","name:secret","SECRET_KEY","\x1b"):
            self.assertNotIn(value,prompt)
        self.assertIn("error occurred",prompt); self.assertIn("what happened?",prompt)
    def test_redacts_quoted_json_credentials(self):
        text=a.clean_text('{"api_key":"JSON_SECRET","password":"P@SS"}',a.MAX_LOG)
        self.assertNotIn("JSON_SECRET",text); self.assertNotIn("P@SS",text)
    def test_limit_and_stale_snapshot(self):
        for now in (NOW-1,NOW+a.MAX_AGE+1):
            with self.assertRaises(HarborError): a.make_prompt(self.report,"Services",now=now)
        for question,logs in (("x"*(a.MAX_QUESTION+1),""),("","x"*(a.MAX_LOG+1))):
            with self.assertRaises(HarborError): a.make_prompt(self.report,"Services",question,logs,now=NOW)
    def test_no_unrecognized_focus(self):
        with self.assertRaises(HarborError): a.make_prompt(self.report,"unknown",now=NOW)

class Catalog(unittest.TestCase):
    def test_filter_cloud_and_invalid_models(self):
        rows=[row(),row("test:cloud"),row("test-cloud:latest"),row("remote",remote_host="host"),
              row("alias",remote_model="test"),row("bad",size=0),row("bad-digest",digest="bad"),
              row("non-gguf",details={"format":"other"}),row("http://evil.invalid?x"),None]
        self.assertEqual(a.model_catalog({"models":rows}),{MODEL:DIGEST})
    def test_invalid_catalog(self):
        for obj in (None,{},{"models":"string"}):
            with self.assertRaises(HarborError): a.model_catalog(obj)
    def test_no_cloud_confirmation_no_calls(self):
        with patch.object(a,"_request") as req:
            with self.assertRaises(HarborError): a.ask(MODEL,DIGEST,"question",lambda:True)
            req.assert_not_called()
    def test_inactive_before_request_no_calls(self):
        with patch.object(a,"_request") as req:
            with self.assertRaises(HarborError): a.ask(MODEL,DIGEST,"question",lambda:False,True)
            req.assert_not_called()
    def test_changed_model_digest_prevents_submission(self):
        with patch.object(a,"_request",return_value={"models":[row(digest="b"*64)]}) as req:
            with self.assertRaises(HarborError): a.ask(MODEL,DIGEST,"question",lambda:True,True)
            self.assertEqual(req.call_count,1)
    def test_inactive_after_catalog_prevents_submission(self):
        active=iter([True,False])
        with patch.object(a,"_request",return_value={"models":[row()]}) as req:
            with self.assertRaises(HarborError): a.ask(MODEL,DIGEST,"question",lambda:next(active),True)
            self.assertEqual(req.call_count,1)
    def test_unknown_model_prevents_submission(self):
        with patch.object(a,"_request",return_value={"models":[row()]}) as req:
            with self.assertRaises(HarborError): a.ask("unknown",DIGEST,"question",lambda:True,True)
            self.assertEqual(req.call_count,1)
    def test_expired_entitlement_after_answer_discards_response(self):
        active=iter([True,True,False])
        with patch.object(a,"_request",side_effect=[{"models":[row()]},{"done":True,"message":{"role":"assistant","content":"not shown"}}]):
            with self.assertRaisesRegex(HarborError,"discarded"): a.ask(MODEL,DIGEST,"question",lambda:next(active),True)

class LocalHTTP(unittest.TestCase):
    def setUp(self):
        self.requests=[]
        self.responses={
            "/api/tags":(200,{"models":[row()]}),
            "/api/chat":(200,{"done":True,"message":{"role":"assistant","content":"Review storage usage.","thinking":"hidden reasoning"}})
        }
        test=self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def respond(self):
                n=int(self.headers.get("Content-Length","0"))
                raw=self.rfile.read(n) if n else b""
                test.requests.append((self.command,self.path,json.loads(raw) if raw else None))
                status,obj=test.responses[self.path]
                data=obj if isinstance(obj,bytes) else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(data)))
                if status==302: self.send_header("Location","http://example.invalid/private")
                self.end_headers()
                try: self.wfile.write(data)
                except (BrokenPipeError,ConnectionResetError): pass
            do_GET=do_POST=respond
        self.server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.port=patch.object(a,"PORT",self.server.server_port); self.port.start()
    def tearDown(self):
        self.port.stop(); self.server.shutdown(); self.server.server_close(); self.thread.join()
    def request(self):
        return a.ask(MODEL,DIGEST,"reviewed text",lambda:True,True)
    def test_real_loopback_request_exact_payload(self):
        with patch.dict(os.environ,{"HTTP_PROXY":"http://example.invalid:9999","NO_PROXY":""}):
            answer=self.request()
        self.assertEqual(answer,"Review storage usage.")
        self.assertEqual([(x,y) for x,y,_ in self.requests],[("GET","/api/tags"),("POST","/api/chat")])
        body=self.requests[1][2]
        self.assertEqual(body["messages"],[{"role":"system","content":a.SYSTEM},{"role":"user","content":"reviewed text"}])
        self.assertFalse(body["stream"]); self.assertNotIn("tools",body); self.assertNotIn("hidden reasoning",answer)
    def test_redirect_never_followed(self):
        self.responses["/api/tags"]=(302,{"error":"secret"})
        with self.assertRaisesRegex(HarborError,"302"): self.request()
        self.assertEqual(len(self.requests),1)
    def test_error_body_not_disclosed(self):
        self.responses["/api/chat"]=(403,{"error":"sensitive error text"})
        with self.assertRaises(HarborError) as cm: self.request()
        self.assertNotIn("sensitive",str(cm.exception)); self.assertIn("403",str(cm.exception))
    def test_oversized_response_rejected(self):
        self.responses["/api/tags"]=(200,b"x"*(a.MAX_RESPONSE+1))
        with self.assertRaisesRegex(HarborError,"size"): self.request()
    def test_malformed_json_rejected(self):
        self.responses["/api/tags"]=(200,b"<html>")
        with self.assertRaises(HarborError): self.request()
    def test_model_tool_calls_not_used_or_displayed(self):
        self.responses["/api/chat"]=(200,{"done":True,"message":{"role":"assistant","content":"text","tool_calls":[{"function":{"name":"shell"}}]}})
        with self.assertRaisesRegex(HarborError,"text-only"): self.request()
    def test_incomplete_or_blank_response(self):
        for obj in ({"done":False,"message":{"role":"assistant","content":"text"}},
                    {"done":True,"message":{"role":"assistant","content":""}}):
            self.responses["/api/chat"]=(200,obj)
            with self.assertRaises(HarborError): self.request()
    def test_output_limit_and_control_filter(self):
        self.responses["/api/chat"]=(200,{"done":True,"done_reason":"length","message":{"role":"assistant","content":"x"*20+"\x1b"+"x"*(a.MAX_ANSWER+20)}})
        answer=self.request()
        self.assertNotIn("\x1b",answer); self.assertIn("response limit",answer)
    def test_nontext_message_rejected(self):
        self.responses["/api/chat"]=(200,{"done":True,"message":{"role":"assistant","content":{"cmd":"do not run"}}})
        with self.assertRaises(HarborError): self.request()

class Wiring(unittest.TestCase):
    def test_pro_guard_and_scoped_session(self):
        source=(Path(__file__).parents[1]/"serverharbor/assistant_ui.py").read_text()
        self.assertIn("self.management_guard(pro=True)",source)
        self.assertIn("self.tm_scope(p)==scope",source)
        self.assertIn("scan_command(False)",source)
        self.assertNotIn("run_remote(",source)
        self.assertNotIn("subprocess",source)
    def test_reset_on_switch_and_expiry(self):
        root=Path(__file__).parents[1]/"serverharbor"
        self.assertIn("self.reset_assistant()", (root/"app.py").read_text())
        self.assertIn("self.reset_assistant()", (root/"billing_ui.py").read_text())

if __name__=="__main__": unittest.main()
