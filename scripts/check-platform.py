#!/usr/bin/env python3
"""Local diagnostic only: no server connections, keyring access or purchases."""
import importlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from serverharbor import __version__

def report():
    items = {}
    for name in ("ssh", "ssh-keyscan", "openssl", "flatpak", "flatpak-builder"):
        items[name] = bool(shutil.which(name))
    modules = {}
    try:
        import gi
        for ns, version in (("Gtk", "4.0"), ("Adw", "1"), ("Vte", "3.91"), ("Secret", "1")):
            try:
                gi.require_version(ns, version)
                obj = importlib.import_module("gi.repository." + ns)
                modules[ns] = bool(obj)
            except (ImportError, ValueError, OSError):
                modules[ns] = False
    except (ImportError, OSError):
        modules = {ns:False for ns in ("Gtk","Adw","Vte","Secret")}
    os_id = ""
    if sys.platform.startswith("linux"):
        try:
            os_id = platform.freedesktop_os_release().get("ID","")
        except (AttributeError,OSError):
            pass
    return {"serverharbor":__version__,"platform":platform.system(),
            "architecture":platform.machine(),"linux_distribution_id":os_id,
            "python":platform.python_version(),"tools_available":items,
            "host_bindings_importable":modules,
            "native_live_mode_supported":sys.platform.startswith("linux"),
            "flatpak_sandbox":Path("/.flatpak-info").exists(),
            "note":"Presence is not a functional test; Flatpak bundles its own bindings."}

def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ui-smoke",action="store_true",help="Run the synthetic Free and Pro UI tests using this Python runtime.")
    args=parser.parse_args()
    data=report()
    print(json.dumps(data,indent=2),flush=True)
    if not args.ui_smoke: return 0
    if not all(data["host_bindings_importable"].get(m) for m in ("Gtk","Adw")):
        print("GTK4/Adwaita missing from this Python runtime.",file=sys.stderr); return 2
    env=dict(os.environ,G_DEBUG="fatal-criticals")
    for extra in ([],["--pro-preview"]):
        try:
            print("Starting offline " + ("Pro" if extra else "Free") + " UI checks.",flush=True)
            rc=subprocess.run([sys.executable,"-m","serverharbor","--ui-smoke-test",*extra],
                              cwd=ROOT,env=env,timeout=150,check=False).returncode
        except (OSError,subprocess.TimeoutExpired) as exc:
            print(f"UI smoke could not complete: {exc}",file=sys.stderr); return 3
        if rc!=0: return rc
    return 0

if __name__=="__main__":
    raise SystemExit(main())
