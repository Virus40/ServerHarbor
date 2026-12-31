import io,json,os,sqlite3,subprocess,tempfile,unittest
from pathlib import Path
from serverharbor.entitlements import (Billing, PLANS, MAX_LEASE, PRODUCT, code_hash, new_code, sign_claims, verify_token,
    valid_claims, trusted_checkout_url, load_config)
from serverharbor.core import HarborError, Server
from serverharbor.dashboard import *
from billing.service import Service,Settings,Conflict,BillingError,StripeUnavailable

NOW=1800000000
class FakeStripe:
    def __init__(self,live=False):
        self.live=live; self.calls=[]; self.session_state="open"; self.plan="monthly"; self.sub_status="active"
        self.period=(NOW-100,NOW+2592000); self.paid=True; self.refunded=False; self.disputed=False;self.offline=False
        self.bad_price=False; self.wrong_line=False; self.sid="cs_test_one"; self.h=""
    def call(self,method,path,params=None,idempotency=None):
        self.calls.append((method,path,params,idempotency))
        if self.offline: raise StripeUnavailable("offline")
        p=self.plan; amount=PLANS[p][0]; price="price_"+p
        if path.startswith("prices/"):
            plan=path.split("/")[-1][6:]; self.plan=plan
            return {"id":"price_"+plan,"currency":"usd","unit_amount":5 if self.bad_price else PLANS[plan][0],"active":True,"livemode":self.live,"type":"one_time" if plan=="lifetime" else "recurring",
                    "recurring":None if plan=="lifetime" else {"interval":"month" if plan=="monthly" else "year","interval_count":1}}
        if method=="POST" and path=="checkout/sessions":
            self.h=params["client_reference_id"]
            return {"id":self.sid,"url":"https://checkout.stripe.com/c/pay/test"}
        if path.startswith("checkout/sessions/"):
            return {"id":self.sid,"livemode":self.live,"client_reference_id":self.h,"mode":"payment" if p=="lifetime" else "subscription","status":self.session_state,
                    "line_items":{"data":[{"price":{"id":"price_wrong" if self.wrong_line else price},"quantity":1}]},
                    "url":"https://checkout.stripe.com/c/pay/test","payment_status":"paid" if self.paid else "unpaid",
                    "payment_intent":"pi_test_one","subscription":"sub_test_one","customer":"cus_test_one"}
        if path.startswith("subscriptions/"):
            return {"id":"sub_test_one","livemode":self.live,"customer":"cus_test_one","status":self.sub_status,"current_period_end":NOW+99999999,"items":{"data":[{"price":{"id":price},"quantity":1}]}}
        if path=="invoices":
            start,end=self.period
            return {"data":[{"status":"paid","subscription":"sub_test_one","customer":"cus_test_one","currency":"usd","amount_paid":amount,"payment_intent":"pi_test_one",
                             "lines":{"data":[{"price":{"id":price},"type":"subscription","proration":False,"period":{"start":start,"end":end}}]}}] if self.paid else []}
        if path.startswith("payment_intents/"):
            return {"status":"succeeded","currency":"usd","amount_received":amount,"livemode":self.live,"latest_charge":{"paid":True,"refunded":self.refunded,"amount_refunded":amount if self.refunded else 0,"disputed":self.disputed}}
        if path=="billing_portal/sessions": return {"url":"https://billing.stripe.com/p/session/test"}
        raise AssertionError(path)

@unittest.skipUnless(__import__("shutil").which("openssl"),"OpenSSL missing")
class BillingFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keyroot=tempfile.TemporaryDirectory(); cls.key=Path(cls.keyroot.name)/"private.pem"
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(cls.key)],check=True,capture_output=True); cls.key.chmod(0o600)
        cls.public=subprocess.run(["openssl","pkey","-in",str(cls.key),"-pubout"],check=True,capture_output=True,text=True).stdout
    @classmethod
    def tearDownClass(cls): cls.keyroot.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.now=NOW
        self.stripe=FakeStripe()
        self.service=Service(Settings("https://billing.example.invalid",{p:"price_"+p for p in PLANS},self.key,self.root/"db.sqlite",False,"bpc_test"),self.stripe,lambda:self.now)
        self.config={"api_url":"https://billing.example.invalid","public_key":self.public,"allow_preview":False,"mode":"test"}
        self.client=Billing(self.root/"client",self.config,self.request,lambda:self.now)
    def tearDown(self): self.tmp.cleanup()
    def request(self,config,route,code,body=None):
        raw=json.dumps(body or {}).encode()
        status=[]
        env={"PATH_INFO":"/v1/"+route,"REQUEST_METHOD":"POST","HTTP_AUTHORIZATION":"Bearer "+code,"CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw)}
        response=json.loads(b"".join(self.service(env,lambda s,h:status.append(s))))
        if not status[0].startswith("200"): raise HarborError(response["error"])
        return response
    def buy(self,plan):
        self.client.begin(plan); self.stripe.session_state="complete"
        self.assertEqual(self.client.refresh(),"active"); self.assertTrue(self.client.active())
    def test_price_values(self):
        self.assertEqual([PLANS[p][0] for p in ("monthly","annual","lifetime")],[599,5999,7999])
    def test_pending_does_not_unlock_and_checkout_idempotent(self):
        self.client.begin("monthly"); self.assertFalse(self.client.active())
        self.assertEqual(self.client.refresh(),"pending")
        self.client.begin("monthly")
        posts=[c for c in self.stripe.calls if c[0]=="POST" and c[1]=="checkout/sessions"]
        self.assertEqual(len(posts),1);self.assertEqual(posts[0][2]["mode"],"subscription")
        self.assertNotIn(self.client.code,json.dumps(posts)); self.assertTrue(posts[0][3].startswith("serverharbor-"))
        with self.assertRaises(HarborError): self.client.reset_inactive()
    def test_monthly_paid_period_and_renewal(self):
        self.buy("monthly")
        self.assertEqual(self.client.claims["paid_until"],self.stripe.period[1])
        self.assertEqual(self.client.claims["exp"],NOW+MAX_LEASE)
        self.now=self.stripe.period[1]
        self.assertFalse(self.client.active())
        self.stripe.sub_status="past_due"; self.stripe.paid=False
        self.assertEqual(self.client.refresh(),"expired")
        self.assertFalse(self.client.active())
        self.stripe.paid=True; self.stripe.sub_status="active"; self.stripe.period=(self.now,self.now+2592000)
        self.assertEqual(self.client.refresh(),"active"); self.assertTrue(self.client.active())
    def test_annual_lease_never_outlives_paid_period(self):
        self.stripe.period=(NOW-31535900,NOW+10); self.buy("annual")
        self.assertEqual(self.client.claims["exp"],NOW+10)
        self.now=NOW+10; self.assertFalse(self.client.active())
    def test_cancellation_keeps_paid_period_then_closes(self):
        self.buy("monthly")
        self.stripe.sub_status="active"
        self.assertEqual(self.client.refresh(),"active")
        self.stripe.sub_status="canceled"
        self.assertEqual(self.client.refresh(),"closed"); self.assertFalse(self.client.active())
        self.client.reset_inactive(); self.assertEqual(self.client.code,"")
    def test_lifetime_restore_and_refund(self):
        self.buy("lifetime"); self.assertEqual(self.client.claims["exp"],0)
        self.now+=100*365*86400
        self.assertTrue(self.client.active())
        backup=self.client.lifetime_backup()
        other=Billing(self.root/"other",self.config,self.request,lambda:self.now)
        self.stripe.offline=True; self.assertEqual(other.restore(backup),"active"); self.assertTrue(other.active())
        with self.assertRaises(HarborError): other.refresh()
        self.assertTrue(other.active())
        self.stripe.offline=False; self.stripe.refunded=True
        self.assertEqual(other.refresh(),"revoked"); self.assertFalse(other.active())
    def test_restore_by_code_and_persist(self):
        self.buy("annual")
        other=Billing(self.root/"other",self.config,self.request,lambda:self.now)
        self.assertEqual(other.restore(self.client.code),"active")
        other=Billing(self.root/"other",self.config,self.request,lambda:self.now)
        self.assertTrue(other.active()); self.assertEqual(other.path.stat().st_mode&0o777,0o600)
        self.assertEqual(other.portal(),"https://billing.stripe.com/p/session/test")
    def test_unpaid_lifetime_does_not_unlock(self):
        self.client.begin("lifetime"); self.stripe.session_state="complete"; self.stripe.paid=False
        self.assertEqual(self.client.refresh(),"pending"); self.assertFalse(self.client.active())
    def test_price_mismatch_never_creates_checkout(self):
        self.stripe.bad_price=True
        with self.assertRaises(HarborError): self.client.begin("monthly")
        self.assertFalse(any(c[0]=="POST" for c in self.stripe.calls))
    def test_mismatched_line_item_no_grant(self):
        self.client.begin("annual"); self.stripe.session_state="complete"; self.stripe.wrong_line=True
        with self.assertRaises(HarborError): self.client.refresh()
        self.assertFalse(self.client.active())
    def test_chargeback_revokes_lifetime(self):
        self.buy("lifetime"); self.stripe.disputed=True
        self.assertEqual(self.client.refresh(),"revoked");self.assertFalse(self.client.active())
    def test_signature_tampering_and_wrong_code(self):
        self.buy("monthly")
        token=self.client.token; a,b=token.split(".")
        with self.assertRaises(HarborError): verify_token(("A" if a[0]!="A" else "B")+a[1:]+"."+b,self.public,self.client.code,self.now)
        with self.assertRaises(HarborError): verify_token(token,self.public,new_code(),self.now)
    def test_wrong_claim_period_fails(self):
        code=new_code(); claims={"aud":PRODUCT,"sub":code_hash(code),"plan":"monthly","iat":NOW,"exp":NOW+MAX_LEASE+1,"paid_until":NOW+MAX_LEASE+1,"mode":"test"}
        with self.assertRaises(HarborError): verify_token(sign_claims(claims,self.key),self.public,code,NOW)
    def test_test_license_cannot_unlock_live_even_with_same_key(self):
        self.buy("lifetime")
        config=dict(self.config,mode="live")
        other=Billing(self.root/"other",config,self.request,lambda:self.now)
        with self.assertRaises(HarborError): other.restore(self.client.lifetime_backup())
        self.assertFalse(other.active())
    def test_expiry_after_offline_preserves_until_lease_only(self):
        self.buy("monthly");self.stripe.offline=True
        with self.assertRaises(HarborError): self.client.refresh()
        self.assertTrue(self.client.active())
        self.now+=MAX_LEASE;self.assertFalse(self.client.active())
    def test_browser_return_is_not_a_grant(self):
        self.client.begin("monthly")
        status=[]
        body=b"".join(self.service({"REQUEST_METHOD":"GET","PATH_INFO":"/checkout/success"},lambda s,h:status.append(s)))
        self.assertIn(b"does not confirm payment",body); self.assertFalse(self.client.active())
    def test_lifetime_unknown_db_record_retains_offline_license(self):
        self.buy("lifetime")
        with self.service.db() as db: db.execute("DELETE FROM purchases")
        with self.assertRaises(HarborError): self.client.refresh()
        self.assertTrue(self.client.active())
    def test_db_context_closes_and_commits(self):
        with self.service.db() as db:
            db.execute("INSERT INTO purchases VALUES (?,?,?,NULL)",("test-hash","monthly",NOW))
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")
        self.assertEqual(self.service.row("test-hash")["plan"],"monthly")
    def test_db_context_closes_and_rolls_back_on_error(self):
        with self.assertRaisesRegex(ValueError,"fixture"):
            with self.service.db() as db:
                db.execute("INSERT INTO purchases VALUES (?,?,?,NULL)",("test-hash","monthly",NOW))
                raise ValueError("fixture")
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")
        self.assertIsNone(self.service.row("test-hash"))
    def test_purchase_plan_conflict(self):
        self.client.begin("monthly")
        with self.assertRaises(HarborError): self.client.begin("annual")
        self.assertEqual(len([c for c in self.stripe.calls if c[0]=="POST"]),1)
    def test_subscription_chargeback_never_issues_lease(self):
        self.client.begin("monthly");self.stripe.session_state="complete";self.stripe.disputed=True
        self.assertEqual(self.client.refresh(),"expired");self.assertFalse(self.client.active())

class ConfigAndLayout(unittest.TestCase):
    def test_unconfigured_preview_and_configured_no_preview(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"config.json"
            path.write_text(json.dumps({"api_url":"","public_key":"","allow_preview":True}))
            self.assertTrue(load_config(path)["allow_preview"])
            path.write_text(json.dumps({"api_url":"https://example.invalid","public_key":"-----BEGIN PUBLIC KEY-----\nxx","allow_preview":True,"mode":"test"}))
            self.assertFalse(load_config(path)["allow_preview"])
            path.write_text(json.dumps({"api_url":"http://example.invalid","public_key":"-----BEGIN PUBLIC KEY-----","allow_preview":True,"mode":"live"}))
            self.assertFalse(load_config(path)["allow_preview"]); self.assertFalse(load_config(path)["api_url"])
    def test_checkout_host_whitelist(self):
        for u in ("http://checkout.stripe.com/pay","https://checkout.stripe.com.evil.example/pay","https://evil.example@checkout.stripe.com/pay","https://checkout.stripe.com:443/pay"):
            with self.assertRaises(HarborError): trusted_checkout_url(u)
    def test_dashboard_saves_and_restores_on_pro(self):
        with tempfile.TemporaryDirectory() as d:
            layout=default_layout(); layout["columns"]=2;layout["hidden"]=["cpu"];layout["order"].reverse()
            save_layout(d,True,layout)
            self.assertEqual(layout_for(d,True),layout)
            self.assertEqual(layout_for(d,False),default_layout())
            self.assertEqual(layout_for(d,True),layout)
            with self.assertRaises(HarborError): save_layout(d,False,layout)
    def test_invalid_layout_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"dashboard.json").write_text('{"order":["bad"]}')
            self.assertEqual(layout_for(d,True),default_layout())
            data=default_layout();data["hidden"]=list(CARDS)
            with self.assertRaises(HarborError): validate_layout(data)
    def test_free_profile_gate_preserves_others(self):
        profiles=[Server.new("Example "+str(i),"server"+str(i)+".lan","admin") for i in range(4)]
        self.assertEqual([profile_allowed(False,profiles,p) for p in profiles],[True,True,False,False])
        self.assertTrue(all(profile_allowed(True,profiles,p) for p in profiles))
        self.assertEqual(len(profiles),4)
