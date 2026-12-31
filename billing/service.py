"""Stripe-backed purchase and signed entitlement service (WSGI).

The desktop never possesses Stripe credentials or the private signing key.
Canonical Stripe objects are retrieved for every entitlement refresh. The
browser return page never grants access, and no event payload is trusted.
"""
from __future__ import annotations
import json, os, re, sqlite3, time, urllib.request, urllib.parse, urllib.error
from pathlib import Path
from dataclasses import dataclass
from contextlib import contextmanager, closing
from serverharbor.entitlements import (PLANS, PRODUCT, MAX_LEASE, code_hash, canonical,
    sign_claims, valid_api_url, trusted_checkout_url, NoRedirect)
from serverharbor.core import HarborError

API_VERSION="2024-06-20"
PRICE_ID=re.compile(r"price_[A-Za-z0-9]+\Z")
ID_RE=re.compile(r"[A-Za-z0-9_]{4,200}\Z")

class BillingError(Exception): pass
class StripeUnavailable(BillingError): pass
class Conflict(BillingError): pass

def stripe_id(value):
    if isinstance(value,dict): value=value.get("id")
    if not isinstance(value,str) or not ID_RE.fullmatch(value): raise BillingError("Stripe returned an invalid object identifier.")
    return value

class Stripe:
    def __init__(self,key):
        if not isinstance(key,str) or not key.startswith(("sk_test_","sk_live_","rk_test_","rk_live_")): raise ValueError("Configure a valid Stripe secret/restricted API key.")
        self.key=key
    def call(self,method,path,params=None,idempotency=None):
        data=urllib.parse.urlencode(params or {},doseq=True).encode()
        url="https://api.stripe.com/v1/"+path
        headers={"Authorization":"Bearer "+self.key,"Stripe-Version":API_VERSION,"Accept":"application/json"}
        if idempotency: headers["Idempotency-Key"]=idempotency
        if method=="GET":
            if data: url+="?"+data.decode()
            data=None
        else: headers["Content-Type"]="application/x-www-form-urlencoded"
        try:
            req=urllib.request.Request(url,data=data,headers=headers,method=method)
            with urllib.request.build_opener(NoRedirect()).open(req,timeout=15) as r: raw=r.read(2*1024*1024+1)
            if len(raw)>2*1024*1024: raise ValueError()
            obj=json.loads(raw)
            if not isinstance(obj,dict): raise ValueError()
            return obj
        except urllib.error.HTTPError as exc:
            try: exc.close()
            except OSError: pass
            raise StripeUnavailable("Payment provider unavailable. Try again later.") from None
        except (OSError,ValueError,HarborError): raise StripeUnavailable("Payment provider unavailable. Try again later.") from None

@dataclass(frozen=True)
class Settings:
    origin:str
    prices:dict
    signing_key:Path
    db:Path
    live:bool
    portal_config:str=""
    automatic_tax:bool=False
    @classmethod
    def from_env(cls):
        url=os.environ["SH_PUBLIC_ORIGIN"].rstrip("/")
        prices={p:os.environ["SH_PRICE_"+p.upper()] for p in PLANS}
        if not valid_api_url(url) or not all(PRICE_ID.fullmatch(v) for v in prices.values()) or len(set(prices.values()))!=3:
            raise ValueError("Configure an HTTPS origin and three distinct Stripe price IDs.")
        key=Path(os.environ["SH_SIGNING_KEY"]); db=Path(os.environ["SH_BILLING_DB"])
        mode=os.environ.get("SH_STRIPE_MODE","test")
        if mode not in ("test","live"): raise ValueError("SH_STRIPE_MODE must be test or live.")
        live=mode=="live"
        portal=os.environ["SH_PORTAL_CONFIGURATION"]
        if not re.fullmatch(r"bpc_[A-Za-z0-9]+",portal): raise ValueError("Configure the Stripe customer portal configuration ID.")
        if not key.is_file() or (key.stat().st_mode&0o077): raise ValueError("Signing key must be readable and owner-only (0600).")
        tax=os.environ.get("SH_STRIPE_AUTOMATIC_TAX","false")
        if tax not in ("true","false"): raise ValueError("SH_STRIPE_AUTOMATIC_TAX must be true or false.")
        return cls(url,prices,key,db,live,portal,tax=="true")

class Service:
    def __init__(self,settings,stripe,clock=time.time,signer=sign_claims):
        self.s=settings; self.stripe=stripe; self.clock=clock; self.signer=signer
        settings.db.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        try: fd=os.open(settings.db,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        except FileExistsError: pass
        else: os.close(fd)
        if settings.db.stat().st_mode&0o077: raise ValueError("Billing database must be owner-only.")
        with self.db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS purchases (code_hash TEXT PRIMARY KEY, plan TEXT NOT NULL, created INTEGER NOT NULL, checkout_id TEXT UNIQUE)")
    @contextmanager
    def db(self):
        # A SQLite Connection context commits or rolls back, but does not close.
        with closing(sqlite3.connect(self.s.db,timeout=20)) as db:
            db.row_factory=sqlite3.Row
            with db:
                yield db
    def row(self,h):
        with self.db() as db: return db.execute("SELECT * FROM purchases WHERE code_hash=?",(h,)).fetchone()
    def price(self,plan):
        p=self.stripe.call("GET","prices/"+self.s.prices[plan])
        interval={"monthly":"month","annual":"year","lifetime":None}[plan]
        rec=p.get("recurring")
        if (p.get("id")!=self.s.prices[plan] or p.get("currency")!="usd" or p.get("unit_amount")!=PLANS[plan][0] or
            p.get("active") is not True or p.get("livemode")!=self.s.live or
            (interval is None and (p.get("type")!="one_time" or rec)) or
            (interval is not None and (p.get("type")!="recurring" or not isinstance(rec,dict) or rec.get("interval")!=interval or rec.get("interval_count")!=1))):
            raise BillingError("Configured price does not match the advertised plan.")
        return p
    def session(self,row):
        sid=row["checkout_id"]
        if not sid: return None
        s=self.stripe.call("GET","checkout/sessions/"+stripe_id(sid),{"expand[]":["line_items"]})
        plan=row["plan"]
        if (s.get("id")!=sid or s.get("livemode")!=self.s.live or s.get("client_reference_id")!=row["code_hash"] or
            s.get("mode")!=("payment" if plan=="lifetime" else "subscription")):
            raise BillingError("Purchase verification failed.")
        lines=s.get("line_items",{}).get("data",[])
        if len(lines)!=1 or (lines[0].get("price") or {}).get("id")!=self.s.prices[plan] or lines[0].get("quantity")!=1:
            raise BillingError("Purchase price verification failed.")
        return s
    def checkout(self,h,plan):
        if not isinstance(plan,str) or plan not in PLANS: raise BillingError("Choose a valid plan.")
        # Same recovery code always maps to the same purchase. Stable Stripe
        # idempotency key prevents duplicate sessions on network retry.
        with self.db() as db:
            db.execute("INSERT OR IGNORE INTO purchases VALUES (?,?,?,NULL)",(h,plan,int(self.clock())))
        row=self.row(h)
        if row["plan"]!=plan: raise Conflict("This recovery code already belongs to another plan. Check or restore that purchase first.")
        if row["checkout_id"]:
            s=self.session(row)
            if s.get("status")!="open": raise Conflict("This checkout is no longer open. Check purchase status.")
            return {"url":trusted_checkout_url(s["url"])}
        # Do not retry uncertain creates after Stripe's idempotency retention window.
        if self.clock()-row["created"]>=23*3600: raise Conflict("An old checkout is unresolved. Contact support before creating a new purchase.")
        self.price(plan)
        params={"mode":"payment" if plan=="lifetime" else "subscription",
             "line_items[0][price]":self.s.prices[plan],"line_items[0][quantity]":1,
             "payment_method_types[]":["card"],"client_reference_id":h,
             "success_url":self.s.origin+"/checkout/success","cancel_url":self.s.origin+"/checkout/cancel",
             "metadata[purchase]":h,"allow_promotion_codes":"false"}
        if plan=="lifetime": params["customer_creation"]="always"
        if self.s.automatic_tax:
            params["automatic_tax[enabled]"]="true"; params["billing_address_collection"]="required"
        s=self.stripe.call("POST","checkout/sessions",params,idempotency="serverharbor-"+h)
        sid=stripe_id(s.get("id")); url=trusted_checkout_url(s.get("url"))
        with self.db() as db:
            db.execute("UPDATE purchases SET checkout_id=? WHERE code_hash=? AND (checkout_id IS NULL OR checkout_id=?)",(sid,h,sid))
        if self.row(h)["checkout_id"]!=sid: raise Conflict("Purchase is already linked to a different checkout.")
        return {"url":url}
    def charge_state(self,payment,minimum):
        if not payment: return "unpaid"
        intent=self.stripe.call("GET","payment_intents/"+stripe_id(payment),{"expand[]":["latest_charge"]})
        c=intent.get("latest_charge")
        if intent.get("status")!="succeeded" or intent.get("currency")!="usd" or intent.get("amount_received",0)<minimum or intent.get("livemode")!=self.s.live or not isinstance(c,dict) or c.get("paid") is not True: return "unpaid"
        if c.get("refunded") is True or c.get("amount_refunded",0)>0 or c.get("disputed") is True: return "revoked"
        if c.get("refunded") is False and c.get("amount_refunded")==0 and c.get("disputed") is False: return "paid"
        raise BillingError("Payment charge verification incomplete.")
    def charge_ok(self,payment,minimum): return self.charge_state(payment,minimum)=="paid"
    def grant(self,h,plan,paid_until):
        now=int(self.clock())
        if plan!="lifetime" and paid_until<=now: return {"status":"expired"}
        claims={"aud":PRODUCT,"sub":h,"plan":plan,"iat":now,"paid_until":paid_until,"mode":"live" if self.s.live else "test",
                "exp":0 if plan=="lifetime" else min(now+MAX_LEASE,paid_until)}
        return {"status":"active","plan":plan,"paid_until":paid_until,"token":self.signer(claims,self.s.signing_key)}
    def subscription_status(self,row,s):
        plan=row["plan"]; subid=s.get("subscription")
        if not subid: return {"status":"pending"}
        subid=stripe_id(subid)
        sub=self.stripe.call("GET","subscriptions/"+subid)
        items=sub.get("items",{}).get("data",[])
        if sub.get("id")!=subid or sub.get("livemode")!=self.s.live or sub.get("customer")!=s.get("customer") or len(items)!=1 or (items[0].get("price") or {}).get("id")!=self.s.prices[plan] or items[0].get("quantity")!=1:
            raise BillingError("Subscription verification failed.")
        status=sub.get("status")
        if status in ("canceled","incomplete_expired"): return {"status":"closed"}
        if status not in ("active","past_due"): return {"status":"expired" if status in ("unpaid","paused") else "pending"}
        now=int(self.clock())
        # Do not use current_period_end alone: it may advance before payment.
        # Paid invoices with their matching recurring line provide the actual
        # paid-through boundary, including when a renewal payment fails.
        invoices=self.stripe.call("GET","invoices",{"subscription":subid,"status":"paid","limit":10}).get("data",[])
        for inv in invoices:
            if inv.get("status")!="paid" or inv.get("subscription")!=subid or inv.get("customer")!=s.get("customer") or inv.get("currency")!="usd" or inv.get("amount_paid",0)<PLANS[plan][0]: continue
            for line in inv.get("lines",{}).get("data",[]):
                period=line.get("period",{})
                start,end=period.get("start"),period.get("end")
                if ((line.get("price") or {}).get("id")==self.s.prices[plan] and line.get("type")=="subscription" and
                    line.get("proration") is False and type(start) is int and type(end) is int and start<=now<end and
                    self.charge_ok(inv.get("payment_intent"),PLANS[plan][0])):
                    return self.grant(row["code_hash"],plan,end)
        return {"status":"expired"}
    def status(self,h):
        row=self.row(h)
        if not row: return {"status":"not_purchased"}
        s=self.session(row)
        if not s: return {"status":"pending"}
        if s.get("status")=="expired": return {"status":"checkout_expired"}
        if s.get("status")!="complete": return {"status":"pending"}
        if row["plan"]=="lifetime":
            if s.get("payment_status")!="paid": return {"status":"pending"}
            state=self.charge_state(s.get("payment_intent"),PLANS["lifetime"][0])
            if state=="revoked": return {"status":"revoked"}
            if state!="paid": return {"status":"pending"}
            return self.grant(h,"lifetime",0)
        return self.subscription_status(row,s)
    def portal(self,h):
        row=self.row(h)
        if not row: raise BillingError("No purchase found.")
        s=self.session(row)
        if not s or s.get("status")!="complete" or not s.get("customer"): raise BillingError("Complete checkout before managing billing.")
        params={"customer":stripe_id(s["customer"]),"return_url":self.s.origin+"/checkout/success"}
        if self.s.portal_config: params["configuration"]=self.s.portal_config
        p=self.stripe.call("POST","billing_portal/sessions",params)
        return {"url":trusted_checkout_url(p.get("url"),portal=True)}
    def __call__(self,environ,start_response):
        headers=[("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer")]
        def response(code,data,ctype="application/json"):
            body=canonical(data) if ctype=="application/json" else data.encode()
            start_response(code,headers+[("Content-Type",ctype),("Content-Length",str(len(body)))])
            return [body]
        path=environ.get("PATH_INFO",""); method=environ.get("REQUEST_METHOD")
        if method=="GET" and path in ("/checkout/success","/checkout/cancel"):
            msg="Return to ServerHarbor and select Check purchase. This page does not confirm payment." if path.endswith("success") else "Checkout closed. Return to ServerHarbor to continue or check purchase status."
            return response("200 OK",msg,"text/plain; charset=utf-8")
        if method!="POST" or path not in ("/v1/checkout","/v1/status","/v1/portal"): return response("404 Not Found",{"error":"Not found."})
        try:
            auth=environ.get("HTTP_AUTHORIZATION","")
            if not auth.startswith("Bearer "): raise HarborError("Invalid recovery code.")
            h=code_hash(auth[7:])
            n=int(environ.get("CONTENT_LENGTH") or 0)
            if not 0<=n<=2048: raise ValueError()
            payload=json.loads(environ["wsgi.input"].read(n) or b"{}")
            if not isinstance(payload,dict): raise ValueError()
            if path=="/v1/checkout": obj=self.checkout(h,payload.get("plan"))
            elif path=="/v1/status": obj=self.status(h)
            else: obj=self.portal(h)
            return response("200 OK",obj)
        except StripeUnavailable: return response("503 Service Unavailable",{"error":"Payment provider unavailable. Try again later."})
        except Conflict as e: return response("409 Conflict",{"error":str(e)})
        except (HarborError,BillingError,ValueError,TypeError,KeyError):
            return response("400 Bad Request",{"error":"Purchase request could not be verified. Check the plan or recovery code."})
        except Exception:
            # No request contents, recovery codes or provider secrets in logs.
            return response("503 Service Unavailable",{"error":"Billing service unavailable. Try again later."})

def create_app():
    s=Settings.from_env(); key=os.environ["SH_STRIPE_SECRET"]
    if ("_live_" in key)!=s.live: raise ValueError("Stripe API key mode does not match SH_STRIPE_MODE.")
    return Service(s,Stripe(key))

if __name__=="__main__":
    from wsgiref.simple_server import make_server
    print("Development service listening on 127.0.0.1:8787. Use a TLS reverse proxy for desktop testing.")
    with make_server("127.0.0.1",8787,create_app()) as server: server.serve_forever()
