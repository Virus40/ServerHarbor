"""Opt-in desktop Secret Service access. No file or plaintext fallback."""
import hmac
import threading
from pathlib import Path
from .core import HarborError, run_remote
from . import APP_ID

class Keyring:
    def __init__(self, backend=None):
        self.backend=backend
        self.schema=None
        self._gio=None
        self._glib=None
        self._flatpak=Path("/.flatpak-info").is_file()
        if backend is None:
            try:
                import gi
                gi.require_version("Secret","1")
                from gi.repository import Secret, Gio, GLib
                self.backend=Secret
                self._gio=Gio
                self._glib=GLib
            except (ImportError,ValueError): return
        try:
            self.schema=self.backend.Schema.new(APP_ID+".SSHPassword",
                self.backend.SchemaFlags.NONE,
                {"profile":self.backend.SchemaAttributeType.STRING,"endpoint":self.backend.SchemaAttributeType.STRING})
        except Exception:
            self.backend=None

    @property
    def available(self):
        return self.backend is not None and self.schema is not None

    def attrs(self,profile):
        return {"profile":profile.id,"endpoint":profile.destination}

    def _require(self):
        if not self.available: raise HarborError("Desktop keyring support is unavailable. Use session-only sign-in.")

    def _call(self,fn,*args):
        # Real GI operations can wait for an unlock prompt. Cancel rather than
        # indefinitely blocking the SSH worker. Test backends take None.
        cancel=self._gio.Cancellable() if self._gio else None
        if cancel is None: return fn(*args,None)
        timer=threading.Timer(30,cancel.cancel); timer.daemon=True; timer.start()
        try: return fn(*args,cancel)
        finally: timer.cancel()

    def _collection(self,alias):
        return self._call(self.backend.Collection.for_alias_sync,None,alias,
                          self.backend.CollectionFlags.NONE)

    def _portal_version(self):
        """Inspect only the portal property, never retrieve its master secret."""
        if not self._flatpak or self._gio is None or self._glib is None: return None
        try:
            bus=self._gio.bus_get_sync(self._gio.BusType.SESSION,None)
            reply=bus.call_sync("org.freedesktop.portal.Desktop","/org/freedesktop/portal/desktop",
                "org.freedesktop.DBus.Properties","Get",
                self._glib.Variant("(ss)",("org.freedesktop.portal.Secret","version")),
                self._glib.VariantType.new("(v)"),self._gio.DBusCallFlags.NONE,3000,None)
            version=reply.unpack()[0]
            if hasattr(version,"unpack"): version=version.unpack()
            return int(version) if int(version)>=1 else None
        except Exception: return None

    def _persistent_collection(self,required=False):
        # Do not treat the temporary session collection as persistent storage.
        if not self._gio: return None
        default=self._collection("default")
        if default is None:
            if required: raise HarborError("No default desktop keyring is available.")
            return None
        session=self._collection("session")
        if session is not None and default.get_object_path()==session.get_object_path():
            raise HarborError("The default desktop keyring is session-only.")
        return default

    def probe(self):
        """Read-only status: never reads passwords, creates collections or unlocks."""
        if not self.available:
            return "unavailable","Secret Service bindings are missing."
        try:
            portal=self._portal_version()
            if portal:
                return "ready",f"Flatpak Secret portal v{portal} is advertised. libsecret chooses its storage backend; a remembered sign-in verifies the actual save."
            default=self._persistent_collection()
            if default is None:
                return "not-ready","No default persistent keyring was found. Enable or unlock your desktop wallet."
            if default.get_locked():
                return "locked","Default keyring is locked. Unlock it when signing in."
            return "ready","Default persistent keyring is available. A remembered sign-in verifies the actual save."
        except Exception:
            return "not-ready","Desktop Secret Service is unavailable or session-only. Check your desktop wallet."

    def lookup(self,profile):
        self._require()
        try: return self._call(self.backend.password_lookup_sync,self.schema,self.attrs(profile))
        except Exception as exc: raise HarborError("Could not unlock or read the desktop keyring.") from exc

    def save(self,profile,password):
        self._require()
        try:
            # On Flatpak the public password API can select the portal-encrypted
            # file backend. Direct collection APIs always talk to Secret Service
            # and may fail even though the selected password backend works.
            portal=self._portal_version()
            if not portal: self._persistent_collection()
            ok=self._call(self.backend.password_store_sync,self.schema,self.attrs(profile),None,
                "ServerHarbor SSH: "+profile.name,password)
            if not ok: raise HarborError("Desktop keyring declined the save.")
            if not portal: self._persistent_collection(required=True)
            readback=self.lookup(profile)
            if not isinstance(readback,str) or not hmac.compare_digest(readback.encode(),password.encode()):
                raise HarborError("Desktop keyring did not return the saved password.")
        except Exception as exc:
            raise HarborError("Password save could not be verified. Unlock or enable your desktop keyring and try again.") from exc

    def clear(self,profile):
        self._require()
        try:
            found=self.lookup(profile)
            if found is None: return
            if not self._call(self.backend.password_clear_sync,self.schema,self.attrs(profile)) or self.lookup(profile) is not None:
                raise HarborError("Desktop keyring removal could not be verified.")
        except Exception as exc: raise HarborError("Could not remove the desktop keyring entry. Remove it using the system keyring manager.") from exc

def resolve_password(ring,store,profile,session_password):
    """Only attempt lookup once per job, but permit fresh attempts on reconnect."""
    if session_password is not None:
        return session_password,None
    if not store.remembered(profile):
        return None,None
    try:
        password=ring.lookup(profile)
        if password:
            return password,"Saved password retrieved"
        return None,"Saved password missing — sign in again"
    except HarborError:
        return None,"Keyring unavailable — sign in again"

def save_preference(ring,store,profile,password,remember):
    """Called only after SSH accepted the supplied credential."""
    if remember:
        try:
            ring.save(profile,password)
            store.set_remembered(profile,True)
            return "Password saved • verified"
        except (HarborError,OSError):
            try: store.set_remembered(profile,False)
            except OSError: return "Save unverified • check local permissions"
            return "Password not saved • check keyring"
    if store.remembered(profile):
        try: store.set_remembered(profile,False)
        except OSError: return "Could not disable saved reuse • check permissions"
        try: ring.clear(profile)
        except HarborError: return "Reuse disabled • keyring cleanup needed"
    return "Session-only password"


def first_sign_in(ring,store,profile,password,remember):
    """Confirm SSH independently of dashboard/parser work, then persist choice."""
    result=run_remote(profile,store,"true",timeout=15,password=password)
    if result[0]!=0:
        raise HarborError("SSH sign-in probe did not return success. Password was not saved.")
    return save_preference(ring,store,profile,password,remember)
