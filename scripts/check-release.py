#!/usr/bin/env python3
"""Local upstream readiness checks; not a Flathub validator or submission tool."""
from __future__ import annotations
import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from serverharbor import APP_ID, __version__
from serverharbor.polar_billing import validate_config

# Private upstream repository and RC2 identity; public reachability remains unverified.
PUBLIC_APP_ID = "io.github.virus40.ServerHarbor"

def https_url(text):
    try:
        u = urlsplit(text or "")
        return u.scheme == "https" and bool(u.hostname) and not u.username and not u.password and not u.hostname.endswith((".invalid", ".example", ".localhost")) and u.hostname not in ("example.com", "example.org", "localhost")
    except ValueError:
        return False

def check(root, mode="live", stage="candidate", version=__version__, app_id=APP_ID):
    """Return (errors, notes). No network, no writes, no credentials printed."""
    root = Path(root)
    errors, notes = [], []
    if stage == "publication":
        if mode != "live":
            errors.append("Public readiness requires live Polar configuration.")
        if app_id != PUBLIC_APP_ID:
            errors.append("Private test app ID retained; confirm and migrate to the intended public repository identity.")
    try:
        raw = json.loads((root / "serverharbor/billing_config.json").read_text())
        config = validate_config(raw)
        if not config["enabled"] or config["mode"] != mode:
            errors.append("Billing configuration is not the requested mode.")
        if raw.get("allow_preview") is not False or config["allow_preview"]:
            errors.append("Ordinary Pro preview must be explicitly disabled.")
    except (OSError, ValueError, TypeError, AttributeError):
        errors.append("Invalid or missing public Polar configuration.")
    try:
        component = ET.parse(root / "data" / (app_id + ".metainfo.xml")).getroot()
        if component.findtext("id") != app_id or component.findtext("launchable") != app_id + ".desktop":
            errors.append("AppStream ID and launchable must match the desktop application.")
        release = component.find("releases/release")
        if release is None or release.get("version") != version:
            errors.append("Newest AppStream release must match the application version.")
        is_stable = bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version))
        if release is not None and not is_stable and release.get("type") != "development":
            errors.append("Prerelease metadata must be marked development.")
        description = " ".join(component.find("description").itertext()) if component.find("description") is not None else ""
        if not all(text in description for text in ("two server", "$5.99", "$59.99", "$79.99", "Polar")):
            errors.append("Store description must disclose the Free limit, Pro prices and payment provider.")
        if component.find("content_rating") is None:
            errors.append("AppStream content rating is missing.")
        if stage == "publication":
            if not is_stable or release is None or release.get("type", "stable") != "stable":
                errors.append("A stable release, rather than a release candidate, is required for public readiness.")
            for kind in ("homepage", "bugtracker"):
                if not https_url(component.findtext(f"url[@type='{kind}']")):
                    errors.append(f"Missing real HTTPS {kind} URL; verify ownership and accessibility manually.")
            screenshots = component.findall("screenshots/screenshot")
            if not 3 <= len(screenshots) <= 6 or not any(s.get("type") == "default" for s in screenshots):
                errors.append("Add 3–6 authentic screenshots with one default in AppStream.")
            elif any(not https_url(s.findtext("image")) or not (s.findtext("caption") or "").strip() for s in screenshots):
                errors.append("Each screenshot needs a genuine HTTPS image URL and a caption.")
            license_value = (component.findtext("project_license", "") or "").strip()
            license_text = ""
            for name in ("LICENSE", "LICENSE.txt", "COPYING"):
                try:
                    candidate = (root / name).read_text(encoding="utf-8").strip()
                except (OSError, UnicodeError):
                    continue
                if candidate:
                    license_text = candidate
                    break
            if (not license_value or not license_text or
                any(marker in license_text for marker in ("REVIEW DRAFT", "[Full legal name", "[Date of adoption]"))):
                errors.append("Owner must select and supply the actual project license and matching metadata, not a review draft.")
            if license_value.partition("=")[0] == "LicenseRef-proprietary" and not https_url(license_value.partition("=")[2]):
                errors.append("Proprietary license metadata must include a real HTTPS link to the approved license.")
    except (OSError, ET.ParseError):
        errors.append("Missing or malformed AppStream metadata.")
    try:
        desktop = (root / "data" / (app_id + ".desktop")).read_text()
        if "Exec=serverharbor" not in desktop.splitlines() or ("Icon=" + app_id) not in desktop.splitlines():
            errors.append("Desktop launcher command/icon does not match the application.")
        ET.parse(root / "data" / (app_id + ".svg"))
    except (OSError, ET.ParseError):
        errors.append("Desktop launcher or icon missing/invalid.")
    if not (root / "PRIVACY.md").is_file():
        errors.append("Privacy documentation is missing.")
    notes.append("Local checks only: no GTK, SSH, checkout, external URL, license validity or Flathub review performed.")
    if stage == "publication":
        notes.append("Human review must still confirm ownership, rights, pricing/renewal, real screenshots, OARS, target builds, reviewer access, and current Flathub policy.")
    return errors, notes

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=("live", "sandbox"), default="live")
    p.add_argument("--stage", choices=("candidate", "publication"), default="candidate")
    a = p.parse_args()
    errors, notes = check(ROOT, a.mode, a.stage)
    print(f"ServerHarbor {__version__} | {a.stage} | Polar {a.mode}")
    for error in errors: print("BLOCK:", error)
    for note in notes: print("NOTE:", note)
    print("BLOCKED" if errors else "Local structural checks passed; NOT approval to publish.")
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
