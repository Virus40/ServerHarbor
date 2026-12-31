"""Public-client Polar checkout and benefit validation. No merchant token or backend."""
from __future__ import annotations
import datetime
import json
import re
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlsplit
from . import __version__
from .core import HarborError, atomic_text
from .entitlements import PLANS, NoRedirect

CONFIG_PATH = Path(__file__).with_name("billing_config.json")
API = {"sandbox":"https://sandbox-api.polar.sh", "live":"https://api.polar.sh"}
PORTAL = {"sandbox":"https://sandbox.polar.sh", "live":"https://polar.sh"}
VERSION = "2026-10"
VALIDATION_PATH = "/v1/customer-portal/license-keys/validate"
RECHECK_SECONDS = 600
SESSION_LEASE = 1800
LINK_ID = r"polar_cl_[A-Za-z0-9_-]+"

class Denied(HarborError):
    """Explicit refusal: no Pro access."""
class Unavailable(HarborError):
    """No authoritative validation; no new grant."""

def uuid_text(value):
    if not isinstance(value,str): raise ValueError("Expected a UUID.")
    u=str(uuid.UUID(value))
    if u!=value.lower(): raise ValueError("Expected a UUID in standard form.")
    return u

def validate_checkout_url(value,mode):
    if not isinstance(value,str) or len(value)>2048 or any(c.isspace() for c in value):
        raise ValueError("Paste the permanent Polar checkout link.")
    u=urlsplit(value)
    if u.scheme!="https" or u.query or u.fragment or u.username or u.password:
        raise ValueError("Use the original HTTPS checkout link, with no query parameters.")
    # Accept documented permanent links, not session URLs or arbitrary destinations.
    if mode=="live" and u.netloc=="buy.polar.sh" and re.fullmatch("/"+LINK_ID+"/?",u.path):
        return value
    if mode in API and u.netloc==urlsplit(API[mode]).netloc and re.fullmatch("/v1/checkout-links/"+LINK_ID+"/redirect/?",u.path):
        return value
    raise ValueError("Checkout must be a permanent Polar link for this environment.")

def disabled(preview=False):
    return {"provider":"polar","mode":"disabled","enabled":False,"allow_preview":preview is True,
            "organization_id":"","benefit_id":"","slug":"","checkout_links":{}}

def validate_config(raw):
    if not isinstance(raw,dict) or raw.get("provider")!="polar": raise ValueError("Expected Polar configuration.")
    mode=raw.get("mode")
    if mode=="disabled":
        if set(raw)-{"provider","mode","allow_preview"}: raise ValueError("Unexpected disabled configuration.")
        return disabled(raw.get("allow_preview") is True)
    if mode not in API: raise ValueError("Choose sandbox or live.")
    if set(raw)-{"provider","mode","allow_preview","organization_id","benefit_id","slug","checkout_links"}:
        raise ValueError("Only public Polar identifiers and checkout links are accepted.")
    org=uuid_text(raw.get("organization_id")); benefit=uuid_text(raw.get("benefit_id"))
    slug=raw.get("slug")
    if not isinstance(slug,str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}",slug): raise ValueError("Enter your Polar organization slug.")
    links=raw.get("checkout_links")
    if not isinstance(links,dict) or set(links)!=set(PLANS): raise ValueError("Three checkout links required.")
    links={k:validate_checkout_url(v,mode) for k,v in links.items()}
    if len(set(links.values()))!=3: raise ValueError("Use a separate checkout link for each price.")
    return dict(provider="polar",mode=mode,enabled=True,allow_preview=False,
                organization_id=org,benefit_id=benefit,slug=slug,checkout_links=links)

def load_config(path=CONFIG_PATH):
    try: return validate_config(json.loads(Path(path).read_text()))
    except (OSError,ValueError,TypeError,AttributeError): return disabled()

def normalize_key(value):
    """Preserve the exact Polar license (including a merchant-defined prefix)."""
    if not isinstance(value,str):
        raise HarborError("Paste a customer license key from Polar.")
    key=value.strip()
    if key.lower().startswith(("polar_oat_","polar_at_","shl.")):
        raise HarborError("Paste your customer license key, not an organization API token or older recovery code.")
    # Polar prefixes can contain spaces. The remote validator, not a guessed
    # client-side format, determines validity. Reject oversized inputs and
    # embedded control characters while retaining printable prefix characters.
    if not 8<=len(key)<=250 or not key.isprintable():
        raise HarborError("Paste the complete license key as a single line from Polar. Spaces within the prefix are allowed.")
    return key

def validate_remote(config,key):
    if not config["enabled"]: raise Unavailable("Polar checkout is not configured.")
    body={"key":normalize_key(key),"organization_id":config["organization_id"],"benefit_id":config["benefit_id"]}
    req=urllib.request.Request(API[config["mode"]]+VALIDATION_PATH,
         data=json.dumps(body,separators=(",",":")).encode(),
         headers={"Content-Type":"application/json","Accept":"application/json","Polar-Version":VERSION,
                  "User-Agent":"ServerHarbor/"+__version__},method="POST")
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=15) as response:
            if response.status!=200: raise Unavailable("Unexpected Polar response.")
            raw=response.read(65537)
        if len(raw)>65536: raise ValueError()
        data=json.loads(raw)
        if not isinstance(data,dict): raise ValueError()
        return data
    except urllib.error.HTTPError as exc:
        # Never log or expose response body: may contain the customer's key and
        # personal details. Report only the status and safe edge diagnostics.
        code=exc.code
        headers=exc.headers or {}
        # HTTPError owns a response stream even though the request failed.
        # Close it without reading or storing the potentially sensitive body.
        try: exc.close()
        except OSError: pass
        is_json="application/json" in headers.get("Content-Type","").lower()
        ray=headers.get("CF-Ray","")
        ray_note=f" Ray ID: {ray}." if re.fullmatch(r"[0-9a-fA-F]{8,40}(?:-[A-Z]{3,6})?",ray) else ""
        if code in (400,404):
            raise Denied(f"Polar rejected the license (HTTP {code}). Check its validity, organization and benefit.") from None
        if code==403:
            if not is_json:
                raise Unavailable("Polar or its network security service refused the API request (HTTP 403, non-JSON)."+
                                  ray_note+" Contact Polar support if it persists.") from None
            raise Unavailable("Polar refused license verification (HTTP 403, JSON). Check benefit settings or contact Polar support.") from None
        if code==422:
            raise Unavailable("Polar rejected the request format (HTTP 422). Check the public configuration and report this status.") from None
        if code==429:
            raise Unavailable("Polar rate-limited license verification (HTTP 429). Wait before trying again.") from None
        if code==401:
            raise Unavailable("Polar returned unauthorized (HTTP 401) for the public license endpoint. Contact Polar support.") from None
        raise Unavailable(f"Polar could not verify the license (HTTP {code}). Try again later.") from None
    except (OSError,ValueError,HarborError) as exc:
        raise Unavailable("Polar verification unavailable. Check your connection and try again.") from None

def check_grant(data,config,now):
    if not isinstance(data,dict): raise Unavailable("Unexpected Polar license response.")
    if data.get("status") in ("revoked","disabled","expired"):
        raise Denied("Your Polar license is no longer active.")
    if data.get("status")!="granted":
        raise Unavailable("Unrecognized Polar license status.")
    if data.get("benefit_id")!=config["benefit_id"]:
        raise Denied("This license does not include ServerHarbor Pro.")
    # The request already scopes the organization; reject a mismatch if returned.
    if "organization_id" in data and data["organization_id"]!=config["organization_id"]:
        raise Denied("This license belongs to a different organization.")
    customer=data.get("customer")
    if isinstance(customer,dict) and customer.get("organization_id",config["organization_id"])!=config["organization_id"]:
        raise Denied("This license belongs to a different organization.")
    if "expires_at" not in data: raise Unavailable("Polar omitted license expiry information.")
    expiry=data["expires_at"]
    if expiry is not None:
        try:
            if not isinstance(expiry,str): raise ValueError()
            dt=datetime.datetime.fromisoformat(expiry.replace("Z","+00:00"))
            if dt.tzinfo is None: raise ValueError()
            remaining=dt.timestamp()-now
        except (ValueError,TypeError,OverflowError,OSError): raise Unavailable("Invalid Polar expiry information.") from None
        if remaining<=0: raise Denied("Your license has expired.")
        return min(SESSION_LEASE,remaining)
    return SESSION_LEASE

class Billing:
    """Only a fresh trusted HTTPS response grants access; disk never grants Pro."""
    def __init__(self,root,config=None,request=None,clock=time.time,monotonic=time.monotonic):
        self.config=load_config() if config is None else config
        self.path=Path(root)/("polar-"+self.config["mode"]+".json")
        self.request=request or validate_remote
        self.clock=clock; self.monotonic=monotonic
        self.code=""; self.status="not_purchased"; self.deadline=None
        if self.config["enabled"]:
            try:
                data=json.loads(self.path.read_text())
                # Keep separate keys for separate organizations/benefits/environments.
                if data.get("organization_id")==self.config["organization_id"] and data.get("benefit_id")==self.config["benefit_id"]:
                    self.code=normalize_key(data.get("key")); self.status="unchecked"
            except (OSError,ValueError,TypeError,AttributeError,HarborError): pass
    def active(self): return self.deadline is not None and self.monotonic()<self.deadline
    def begin(self,plan):
        if not self.config["enabled"]: raise HarborError("Polar checkout is not configured.")
        if self.active(): raise HarborError("Pro is already active. Manage your purchase instead.")
        if self.code and self.status!="revoked": raise HarborError("Verify the saved license or manage billing before starting another purchase.")
        if plan not in PLANS: raise HarborError("Choose a valid plan.")
        return validate_checkout_url(self.config["checkout_links"][plan],self.config["mode"])
    def portal(self):
        if not self.config["enabled"]: raise HarborError("Polar checkout is not configured.")
        return PORTAL[self.config["mode"]]+"/"+self.config["slug"]+"/portal"
    def _validate(self,key):
        data=self.request(self.config,key)
        return check_grant(data,self.config,self.clock())
    def refresh(self):
        if not self.code: return "not_purchased"
        try: lease=self._validate(self.code)
        except Denied:
            self.deadline=None; self.status="revoked"; return self.status
        except Unavailable:
            self.status="unavailable"; raise
        self.deadline=self.monotonic()+lease; self.status="active"; return self.status
    def restore(self,code):
        code=normalize_key(code)
        if not self.config["enabled"]: raise HarborError("Polar checkout is not configured.")
        if self.active() and code!=self.code: raise HarborError("Another license is active. Unlink it first.")
        # If the same key was explicitly revoked, invalidate even if an old lease exists.
        if code==self.code: return self.refresh()
        lease=self._validate(code)
        atomic_text(self.path,json.dumps({"key":code,"organization_id":self.config["organization_id"],
                                         "benefit_id":self.config["benefit_id"]})+"\n")
        self.code=code; self.deadline=self.monotonic()+lease; self.status="active"
        return self.status
    def forget(self):
        self.path.unlink(missing_ok=True)
        self.code=""; self.deadline=None; self.status="not_purchased"
