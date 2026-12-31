"""Signed local Pro leases and the (separate) HTTPS billing API client."""
from __future__ import annotations
import base64, hashlib, json, os, re, secrets, subprocess, tempfile, time, urllib.request, urllib.error
from pathlib import Path
from urllib.parse import urlsplit
from .core import HarborError, atomic_text

PRODUCT="serverharbor-pro-v1"
PLANS={"monthly":(599,"$5.99 / month"),"annual":(5999,"$59.99 / year"),"lifetime":(7999,"$79.99 once")}
MAX_LEASE=86400
CODE_RE=re.compile(r"SH-[A-Za-z0-9_-]{43}\Z")
CONFIG_PATH=Path(__file__).with_name("billing_config.json")

def new_code(): return "SH-"+secrets.token_urlsafe(32)
def code_hash(code):
    if not isinstance(code,str) or not CODE_RE.fullmatch(code): raise HarborError("Enter a valid ServerHarbor recovery code.")
    return hashlib.sha256(code.encode()).hexdigest()

def b64(data): return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
def unb64(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9_-]+",value): raise ValueError("Invalid encoding")
    return base64.urlsafe_b64decode(value+"="*(-len(value)%4))

def canonical(data): return json.dumps(data,sort_keys=True,separators=(",",":")).encode()

def openssl_signature(payload,key,signature=None):
    # Ed25519 is one-shot: use regular files so OpenSSL knows the length.
    with tempfile.TemporaryDirectory(prefix="sh-license-") as d:
        p=Path(d); (p/"data").write_bytes(payload)
        if signature is None:
            args=["openssl","pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(p/"data")]
        else:
            (p/"public.pem").write_text(key); (p/"sig").write_bytes(signature)
            args=["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",str(p/"public.pem"),"-in",str(p/"data"),"-sigfile",str(p/"sig")]
        try: r=subprocess.run(args,capture_output=True,timeout=8,check=False)
        except (OSError,subprocess.TimeoutExpired) as e: raise HarborError("License signature verification unavailable.") from e
        if r.returncode: raise HarborError("Invalid license signature.")
        return r.stdout

def sign_claims(claims,key): 
    payload=canonical(claims)
    return b64(payload)+"."+b64(openssl_signature(payload,key))

def verify_token(token,public_key,code,now=None,expected_mode=None):
    now=int(time.time() if now is None else now)
    try:
        if not isinstance(token,str) or len(token)>4096: raise ValueError()
        data,sig=token.split("."); payload=unb64(data); signature=unb64(sig)
        if len(signature)!=64: raise ValueError()
        openssl_signature(payload,public_key,signature)
        c=json.loads(payload)
        if set(c)!={"aud","sub","plan","iat","exp","paid_until","mode"} or c["aud"]!=PRODUCT or c["sub"]!=code_hash(code) or c["plan"] not in PLANS or c["mode"] not in ("test","live"): raise ValueError()
        if expected_mode is not None and c["mode"]!=expected_mode: raise ValueError()
        if any(type(c[k]) is not int for k in ("iat","exp","paid_until")) or c["iat"]<0 or c["iat"]>now+300: raise ValueError()
        if c["plan"]=="lifetime":
            if c["exp"]!=0 or c["paid_until"]!=0: raise ValueError()
        elif not c["iat"]<c["exp"]<=min(c["paid_until"],c["iat"]+MAX_LEASE): raise ValueError()
        return c
    except (ValueError,TypeError,KeyError,HarborError) as e:
        raise HarborError("License is invalid or does not match this purchase.") from e

def valid_claims(claims,now):
    return bool(claims and now>=claims["iat"]-300 and (claims["plan"]=="lifetime" or now<min(claims["exp"],claims["paid_until"])))

def load_config(path=CONFIG_PATH):
    try:
        raw=json.loads(Path(path).read_text())
        url,key=raw.get("api_url",""),raw.get("public_key","")
        if not url and not key: return {"api_url":"","public_key":"","allow_preview":raw.get("allow_preview") is True,"mode":"disabled"}
        if not valid_api_url(url) or not isinstance(key,str) or not key.startswith("-----BEGIN PUBLIC KEY-----"): raise ValueError()
        mode=raw.get("mode")
        if mode not in ("test","live"): raise ValueError()
        return {"api_url":url.rstrip("/"),"public_key":key,"allow_preview":False,"mode":mode}
    except (OSError,TypeError,ValueError,AttributeError):
        return {"api_url":"","public_key":"","allow_preview":False,"mode":"disabled"}

def valid_api_url(url):
    if not isinstance(url,str): return False
    try: u=urlsplit(url)
    except ValueError: return False
    return u.scheme=="https" and bool(u.hostname) and not (u.username or u.password or u.query or u.fragment) and u.path in ("","/")

def trusted_checkout_url(url,portal=False):
    try: u=urlsplit(url)
    except (ValueError,TypeError): raise HarborError("Invalid checkout response.")
    host="billing.stripe.com" if portal else "checkout.stripe.com"
    if u.scheme!="https" or u.netloc!=host or not u.path.startswith("/"): raise HarborError("Unexpected checkout host.")
    return url

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*_args,**_kwargs): raise HarborError("Unexpected billing redirect.")

def api_request(config,route,code,body=None):
    if not config["api_url"]: raise HarborError("Billing is not configured in this build.")
    if route not in ("checkout","status","portal"): raise HarborError("Unknown billing request.")
    code_hash(code)
    req=urllib.request.Request(config["api_url"]+"/v1/"+route,
        data=canonical(body or {}),headers={"Content-Type":"application/json","Authorization":"Bearer "+code,"Accept":"application/json"},method="POST")
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=15) as r:
            raw=r.read(65537)
        if len(raw)>65536: raise ValueError()
        obj=json.loads(raw)
        if not isinstance(obj,dict): raise ValueError()
        return obj
    except urllib.error.HTTPError as e:
        # Only controlled service errors; don't disclose HTML or credentials.
        try:
            with e:
                data=json.loads(e.read(4096)); msg=data.get("error")
                if isinstance(msg,str) and len(msg)<=300: raise HarborError(msg)
        except (ValueError,AttributeError): pass
        raise HarborError("Billing request failed. Try again later.") from e
    except (OSError,ValueError) as e: raise HarborError("Billing service is unavailable. Existing valid access is retained.") from e

class Billing:
    def __init__(self,root,config=None,request=None,clock=time.time):
        self.path=Path(root)/"billing.json"; self.config=load_config() if config is None else config
        self.request=request or api_request; self.clock=clock
        self.code=""; self.token=""; self.claims=None; self.last_seen=0; self.status="not_purchased"
        try:
            data=json.loads(self.path.read_text())
            self.code=data.get("code",""); self.token=data.get("token",""); self.status="unchecked"
            code_hash(self.code)
            seen=data.get("last_seen",0)
            self.last_seen=seen if type(seen) is int and seen>=0 else 0
            if self.token:
                self.claims=verify_token(self.token,self.config["public_key"],self.code,self.now(),self.config.get("mode","disabled"))
                self.status="active" if self.active() else "expired"
        except (OSError,ValueError,TypeError,AttributeError,HarborError):
            self.token=""; self.claims=None
            if not isinstance(self.code,str) or not CODE_RE.fullmatch(self.code): self.code=""
    def now(self): return max(int(self.clock()),self.last_seen)
    def active(self): return valid_claims(self.claims,self.now())
    def persist(self):
        self.last_seen=self.now()
        atomic_text(self.path,json.dumps({"code":self.code,"token":self.token,"last_seen":self.last_seen})+"\n")
    def checkpoint(self):
        if self.code and self.now()>self.last_seen+60: self.persist()
    def begin(self,plan):
        if plan not in PLANS: raise HarborError("Choose a valid plan.")
        if self.active(): raise HarborError("You already have active Pro. Manage your purchase instead.")
        if not self.code:
            self.code=new_code(); self.persist()
        self.status="unchecked"
        data=self.request(self.config,"checkout",self.code,{"plan":plan})
        url=trusted_checkout_url(data.get("url")); self.status="pending"; return url
    def _validate_status(self,data,code):
        state=data.get("status")
        if state=="active":
            token=data.get("token")
            claims=verify_token(token,self.config["public_key"],code,self.now(),self.config.get("mode","disabled"))
            if not valid_claims(claims,self.now()): raise HarborError("Billing service returned an expired license.")
            return state,token,claims
        if state not in ("pending","expired","revoked","not_purchased","checkout_expired","closed"): raise HarborError("Unrecognized billing status.")
        return state,"",None
    def refresh(self):
        if not self.code: return "not_purchased"
        result=self._validate_status(self.request(self.config,"status",self.code),self.code)
        if self.active() and self.claims["plan"]=="lifetime" and result[0] not in ("active","revoked"):
            raise HarborError("Lifetime purchase could not be reconfirmed; existing license retained. Contact support if needed.")
        self.status,self.token,self.claims=result; self.persist(); return self.status
    def lifetime_backup(self):
        if not self.active() or self.claims["plan"]!="lifetime": raise HarborError("No active lifetime license to back up.")
        return "SHL."+b64(canonical({"code":self.code,"token":self.token}))
    def restore(self,code):
        code=code.strip()
        if code.startswith("SHL."):
            try:
                if len(code)>8192: raise ValueError()
                obj=json.loads(unb64(code[4:])); recovery=obj["code"]; token=obj["token"]
                claims=verify_token(token,self.config["public_key"],recovery,self.now(),self.config.get("mode","disabled"))
                if claims["plan"]!="lifetime" or not valid_claims(claims,self.now()): raise ValueError()
                if self.active() and recovery!=self.code: raise ValueError()
            except (KeyError,TypeError,ValueError,HarborError) as e: raise HarborError("Invalid lifetime backup.") from e
            self.code,self.status,self.token,self.claims=recovery,"active",token,claims
            self.persist(); return self.status
        code_hash(code)
        if self.active() and code!=self.code: raise HarborError("Active Pro is already linked. Do not replace an active purchase.")
        state,token,claims=self._validate_status(self.request(self.config,"status",code),code)
        if state=="not_purchased": raise HarborError("No purchase was found for this code.")
        self.code,self.status,self.token,self.claims=code,state,token,claims; self.persist(); return state
    def reset_inactive(self):
        if self.active(): raise HarborError("Cannot reset an active purchase.")
        if self.code and self.status not in ("checkout_expired","not_purchased","closed","revoked"):
            raise HarborError("Check your pending purchase first. Do not start a duplicate checkout.")
        self.code="";self.token="";self.claims=None;self.status="not_purchased"
        self.path.unlink(missing_ok=True)
    def portal(self):
        if not self.code: raise HarborError("Restore or purchase Pro first.")
        return trusted_checkout_url(self.request(self.config,"portal",self.code).get("url"),portal=True)
