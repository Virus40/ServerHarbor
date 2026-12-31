import copy
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch
from serverharbor.core import HarborError
from serverharbor.polar_billing import (Billing, Denied, Unavailable, VERSION, SESSION_LEASE,
    load_config, validate_config, validate_remote, validate_checkout_url, check_grant, normalize_key)
ORG="11111111-1111-4111-8111-111111111111"
BENEFIT="22222222-2222-4222-8222-222222222222"
KEY="SERVERHARBOR-12345678-ABCD"
OTHER="SERVERHARBOR-87654321-DCBA"
RAW={"provider":"polar","mode":"sandbox","organization_id":ORG,"benefit_id":BENEFIT,"slug":"example",
     "checkout_links":{k:"https://sandbox-api.polar.sh/v1/checkout-links/polar_cl_"+k+"/redirect" for k in ("monthly","annual","lifetime")}}
GRANT={"status":"granted","benefit_id":BENEFIT,"expires_at":None,"customer":{"organization_id":ORG}}

class ConfigTests(unittest.TestCase):
    def test_default_preview_only(self):
        c=validate_config({"provider":"polar","mode":"disabled","allow_preview":True}); self.assertFalse(c["enabled"]); self.assertTrue(c["allow_preview"])
    def test_shipped_config_is_live_and_preview_disabled(self):
        c=load_config()
        self.assertTrue(c["enabled"])
        self.assertIn(c["mode"], ("live","sandbox"))
        self.assertFalse(c["allow_preview"])
        if c["mode"]=="live":
            self.assertEqual(c["organization_id"],"9f70d320-2730-451d-af63-ab7bf3e12803")
            self.assertEqual(c["benefit_id"],"6c864d71-1d9d-4812-92c5-e9210cd33220")
            self.assertEqual(c["slug"],"server-harbor")
    def test_shipped_checkout_mapping(self):
        links={
          "monthly":"https://buy.polar.sh/polar_cl_Pkm8IT3SN9RcPXKKpY1SOANuGA8PFiaTk6Njo4Ym44U",
          "lifetime":"https://buy.polar.sh/polar_cl_JKDaGxb4p2hexC2JXzOxd7A5N0FIkF8oHAXil3G6NRZ",
          "annual":"https://buy.polar.sh/polar_cl_K3z1ELGDdVYspuqMGHHFsmkeTP3U2pLhs9CEV18tB8j"
        }
        c=load_config()
        expected=links if c["mode"]=="live" else c["checkout_links"]
        with tempfile.TemporaryDirectory() as d:
            b=Billing(d,request=lambda *_: self.fail("Checkout URL construction must not make a payment request"))
            self.assertFalse(b.active())
            for plan,url in expected.items(): self.assertEqual(b.begin(plan),url)
            self.assertEqual(b.portal(),"https://polar.sh/server-harbor/portal" if c["mode"]=="live" else "https://sandbox.polar.sh/"+c["slug"]+"/portal")
            self.assertFalse(b.active())
    def test_shipped_config_public_fields_only(self):
        from serverharbor.polar_billing import CONFIG_PATH
        raw=json.loads(CONFIG_PATH.read_text())
        self.assertEqual(set(raw),{"provider","mode","organization_id","benefit_id","slug","checkout_links","allow_preview"})
        self.assertIs(raw["allow_preview"],False)
    def test_configured_disables_preview(self):
        r=dict(RAW,allow_preview=True); self.assertFalse(validate_config(r)["allow_preview"])
    def test_invalid_public_id(self):
        with self.assertRaises(ValueError): validate_config(dict(RAW,organization_id="polar_oat_secret"))
    def test_reject_extra_secret(self):
        with self.assertRaises(ValueError): validate_config(dict(RAW,api_key="polar_oat_secret"))
    def test_reject_wrong_environment(self):
        with self.assertRaises(ValueError): validate_checkout_url("https://buy.polar.sh/polar_cl_x","sandbox")
    def test_live_link(self):
        self.assertEqual(validate_checkout_url("https://buy.polar.sh/polar_cl_x","live"),"https://buy.polar.sh/polar_cl_x")
    def test_live_redirect(self):
        self.assertEqual(validate_checkout_url("https://api.polar.sh/v1/checkout-links/polar_cl_x/redirect","live"),"https://api.polar.sh/v1/checkout-links/polar_cl_x/redirect")
    def test_reject_session(self):
        with self.assertRaises(ValueError): validate_checkout_url("https://polar.sh/checkout/session_secret","live")
    def test_reject_spoof(self):
        for url in ("https://buy.polar.sh.evil.invalid/polar_cl_x","http://buy.polar.sh/polar_cl_x","https://buy.polar.sh@evil.invalid/polar_cl_x","https://buy.polar.sh/polar_cl_x?success_url=evil"):
            with self.subTest(url=url),self.assertRaises(ValueError): validate_checkout_url(url,"live")
    def test_duplicate_links(self):
        r=copy.deepcopy(RAW); r["checkout_links"]["annual"]=r["checkout_links"]["monthly"]
        with self.assertRaises(ValueError): validate_config(r)
    def test_bad_config_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"conf"; p.write_text('{"provider":"polar","mode":"live","allow_preview":true}')
            c=load_config(p); self.assertFalse(c["enabled"]); self.assertFalse(c["allow_preview"])
    def test_customer_key_not_api_token(self):
        with self.assertRaises(HarborError): normalize_key("polar_oat_private_secret")
    def test_prefix_supported(self): self.assertEqual(normalize_key(" SH-ABCD12345678 "),"SH-ABCD12345678")
    def test_spaced_prefix_preserved(self):
        self.assertEqual(normalize_key(" SERVERHARBOR PRO-00000000-0000-4000-8000-000000000000\n"),
                         "SERVERHARBOR PRO-00000000-0000-4000-8000-000000000000")
    def test_printable_prefix_preserved(self):
        self.assertEqual(normalize_key("Harbor Pro+ Édition-12345678"),"Harbor Pro+ Édition-12345678")
    def test_interior_controls_rejected(self):
        for value in ("SERVERHARBOR\nPRO-12345678","SERVERHARBOR\tPRO-12345678","SERVERHARBOR\x00PRO-12345678"):
            with self.subTest(value=value),self.assertRaises(HarborError): normalize_key(value)
    def test_size_and_type_rejected(self):
        for value in (None,123,"short","X"*251):
            with self.subTest(value=value),self.assertRaises(HarborError): normalize_key(value)
    def test_uppercase_merchant_token_rejected(self):
        with self.assertRaises(HarborError): normalize_key(" POLAR_OAT_PRIVATE_SECRET ")


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.cfg=validate_config(RAW); self.now=1767225600
    def test_granted(self): self.assertEqual(check_grant(GRANT,self.cfg,self.now),SESSION_LEASE)
    def test_wrong_benefit(self):
        with self.assertRaises(Denied): check_grant(dict(GRANT,benefit_id=ORG),self.cfg,self.now)
    def test_wrong_org(self):
        with self.assertRaises(Denied): check_grant(dict(GRANT,organization_id=BENEFIT),self.cfg,self.now)
    def test_nested_wrong_org(self):
        with self.assertRaises(Denied): check_grant(dict(GRANT,customer={"organization_id":BENEFIT}),self.cfg,self.now)
    def test_revoked(self):
        with self.assertRaises(Denied): check_grant(dict(GRANT,status="revoked"),self.cfg,self.now)
    def test_status_unknown(self):
        with self.assertRaises(Unavailable): check_grant(dict(GRANT,status="paid"),self.cfg,self.now)
    def test_expired(self):
        with self.assertRaises(Denied): check_grant(dict(GRANT,expires_at="2025-01-01T00:00:00Z"),self.cfg,self.now)
    def test_expiry_caps_session(self):
        self.assertEqual(check_grant(dict(GRANT,expires_at="2026-01-01T00:05:00Z"),self.cfg,self.now),300)
    def test_malformed_expiry(self):
        with self.assertRaises(Unavailable): check_grant(dict(GRANT,expires_at="text"),self.cfg,self.now)
    def test_missing_expiry(self):
        with self.assertRaises(Unavailable): check_grant({"status":"granted","benefit_id":BENEFIT},self.cfg,self.now)

class ClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.cfg=validate_config(RAW); self.t=100.; self.grant=GRANT
        self.error=None; self.requests=[]
    def request(self,config,key):
        self.requests.append((config,key))
        if self.error: raise self.error
        return self.grant
    def client(self,cfg=None):
        return Billing(self.root,cfg or self.cfg,self.request,clock=lambda:1767225600,monotonic=lambda:self.t)
    def test_free_does_not_contact(self):
        b=self.client(); self.assertFalse(b.active()); self.assertEqual(b.refresh(),"not_purchased"); self.assertEqual(self.requests,[])
    def test_checkout_does_not_unlock(self):
        b=self.client(); self.assertEqual(b.begin("monthly"),RAW["checkout_links"]["monthly"]); self.assertFalse(b.active())
    def test_portal_without_key(self):
        self.assertEqual(self.client().portal(),"https://sandbox.polar.sh/example/portal")
    def test_spaced_key_activation_and_restart(self):
        key="SERVERHARBOR PRO-00000000-0000-4000-8000-000000000000"
        b=self.client(); self.assertEqual(b.restore(" "+key+"\n"),"active")
        self.assertEqual(self.requests[-1][1],key)
        self.assertEqual(json.loads(b.path.read_text())["key"],key)
        b2=self.client(); self.assertFalse(b2.active()); self.assertEqual(b2.code,key)
        b2.refresh(); self.assertTrue(b2.active()); self.assertEqual(self.requests[-1][1],key)
    def test_spaced_key_still_requires_valid_grant(self):
        key="SERVERHARBOR PRO-00000000-0000-4000-8000-000000000000"
        b=self.client(); self.error=Denied("invalid")
        with self.assertRaises(Denied): b.restore(key)
        self.assertFalse(b.active()); self.assertFalse(b.path.exists())
    def test_purchase_activation(self):
        b=self.client(); self.assertEqual(b.restore(KEY),"active"); self.assertTrue(b.active())
        self.assertEqual(b.code,KEY); self.assertEqual(os.stat(b.path).st_mode&0o777,0o600)
    def test_persist_only_key_no_customer_or_grant(self):
        b=self.client(); b.restore(KEY); self.assertEqual(set(json.loads(b.path.read_text())),{"key","organization_id","benefit_id"})
    def test_restart_rechecks(self):
        b=self.client(); b.restore(KEY); b=self.client(); self.assertEqual(b.code,KEY); self.assertFalse(b.active()); b.refresh(); self.assertTrue(b.active())
    def test_forged_cache_cannot_unlock(self):
        b=self.client(); b.path.write_text(json.dumps({"key":KEY,"organization_id":ORG,"benefit_id":BENEFIT,"deadline":1e12,"status":"active"}))
        self.assertFalse(self.client().active())
    def test_revoked_locks_immediately(self):
        b=self.client(); b.restore(KEY); self.error=Denied("revoked"); self.assertEqual(b.refresh(),"revoked"); self.assertFalse(b.active())
    def test_renewal_revalidation(self):
        b=self.client(); b.restore(KEY); self.t+=1000; b.refresh(); self.t+=1000; self.assertTrue(b.active())
    def test_outage_preserves_only_existing_short_lease(self):
        b=self.client(); b.restore(KEY); self.error=Unavailable("offline")
        with self.assertRaises(Unavailable): b.refresh()
        self.assertTrue(b.active()); self.t+=SESSION_LEASE; self.assertFalse(b.active())
    def test_offline_restart_no_unlock(self):
        b=self.client(); b.restore(KEY); self.error=Unavailable("offline"); b=self.client()
        with self.assertRaises(Unavailable): b.refresh()
        self.assertFalse(b.active())
    def test_invalid_key_not_persisted(self):
        b=self.client(); self.error=Denied("invalid")
        with self.assertRaises(Denied): b.restore(KEY)
        self.assertFalse(b.path.exists()); self.assertFalse(b.active())
    def test_active_license_not_overwritten(self):
        b=self.client(); b.restore(KEY)
        with self.assertRaises(HarborError): b.restore(OTHER)
        self.assertEqual(b.code,KEY)
    def test_unlink_without_touching_data(self):
        b=self.client(); b.restore(KEY); (self.root/"servers.json").write_text("[]"); b.forget()
        self.assertFalse(b.active()); self.assertFalse(b.path.exists()); self.assertTrue((self.root/"servers.json").exists())
    def test_separate_environment(self):
        b=self.client(); b.restore(KEY)
        live=copy.deepcopy(RAW); live["mode"]="live"; live["checkout_links"]={k:"https://buy.polar.sh/polar_cl_"+k for k in RAW["checkout_links"]}
        other=self.client(validate_config(live)); self.assertEqual(other.code,"")
    def test_separate_org(self):
        b=self.client(); b.restore(KEY); c=dict(self.cfg,organization_id=BENEFIT); self.assertEqual(self.client(c).code,"")
    def test_no_duplicate_checkout_with_unverified_key(self):
        b=self.client(); b.restore(KEY); b=self.client()
        with self.assertRaises(HarborError): b.begin("annual")

class HttpTests(unittest.TestCase):
    def setUp(self): self.cfg=validate_config(RAW)
    def test_request_scope_and_no_secret_header(self):
        class Response(io.BytesIO):
            status=200
        with patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
            opener.return_value.open.return_value=Response(json.dumps(GRANT).encode())
            self.assertEqual(validate_remote(self.cfg,KEY),GRANT)
            request=opener.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url,"https://sandbox-api.polar.sh/v1/customer-portal/license-keys/validate")
            self.assertEqual(json.loads(request.data),{"key":KEY,"organization_id":ORG,"benefit_id":BENEFIT})
            self.assertEqual(request.get_header("Polar-version"),VERSION)
            from serverharbor import __version__
            self.assertEqual(request.get_header("User-agent"),"ServerHarbor/"+__version__)
            self.assertNotIn("Authorization",request.headers)
    def test_spaced_key_in_https_body(self):
        class Response(io.BytesIO):
            status=200
        key="SERVERHARBOR PRO-00000000-0000-4000-8000-000000000000"
        with patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
            opener.return_value.open.return_value=Response(json.dumps(GRANT).encode())
            self.assertEqual(validate_remote(self.cfg,key),GRANT)
            request=opener.return_value.open.call_args.args[0]
            self.assertEqual(json.loads(request.data)["key"],key)
            self.assertEqual(json.loads(request.data)["benefit_id"],BENEFIT)
    def test_http_error_streams_are_closed_without_reading(self):
        class SensitiveBody(io.BytesIO):
            def read(self,*args,**kwargs):
                raise AssertionError("Error body must not be read")
        for status in (400,401,403,404,422,429,503):
            with self.subTest(status=status),patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
                body=SensitiveBody(KEY.encode())
                opener.return_value.open.side_effect=urllib.error.HTTPError("url",status,"fixture",{},body)
                with self.assertRaises(Denied if status in (400,404) else Unavailable):
                    validate_remote(self.cfg,KEY)
                self.assertTrue(body.closed)
    def test_not_found_denied(self):
        with patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
            opener.return_value.open.side_effect=urllib.error.HTTPError("url",404,"invalid",{},io.BytesIO(KEY.encode()))
            with self.assertRaises(Denied) as cm: validate_remote(self.cfg,KEY)
            self.assertNotIn(KEY,str(cm.exception))
    def test_service_error_unavailable(self):
        with patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
            opener.return_value.open.side_effect=urllib.error.HTTPError("url",503,"offline",{},io.BytesIO(KEY.encode()))
            with self.assertRaises(Unavailable) as cm: validate_remote(self.cfg,KEY)
            self.assertNotIn(KEY,str(cm.exception))


    def test_non_json_403_reports_status_safe_ray_no_secret(self):
        with patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
            opener.return_value.open.side_effect=urllib.error.HTTPError(
                "url",403,"forbidden",{"Content-Type":"text/html","CF-Ray":"12345678abcdef01-PHX"},io.BytesIO(KEY.encode()))
            with self.assertRaises(Unavailable) as cm: validate_remote(self.cfg,KEY)
            self.assertIn("HTTP 403, non-JSON",str(cm.exception))
            self.assertIn("12345678abcdef01-PHX",str(cm.exception))
            self.assertNotIn(KEY,str(cm.exception))

    def test_json_403_classifies_api_refusal(self):
        with patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
            opener.return_value.open.side_effect=urllib.error.HTTPError(
                "url",403,"forbidden",{"Content-Type":"application/json","CF-Ray":KEY},io.BytesIO(KEY.encode()))
            with self.assertRaises(Unavailable) as cm: validate_remote(self.cfg,KEY)
            self.assertIn("HTTP 403, JSON",str(cm.exception))
            self.assertNotIn(KEY,str(cm.exception))

    def test_bad_format_and_rate_limit_errors(self):
        for code in (401,422,429):
            with self.subTest(code=code),patch("serverharbor.polar_billing.urllib.request.build_opener") as opener:
                opener.return_value.open.side_effect=urllib.error.HTTPError("url",code,"error",{},io.BytesIO(KEY.encode()))
                with self.assertRaises(Unavailable) as cm: validate_remote(self.cfg,KEY)
                self.assertIn(f"HTTP {code}",str(cm.exception))
                self.assertNotIn(KEY,str(cm.exception))
