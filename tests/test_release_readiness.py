"""Private upstream release checks; no checkout, filesystem secrets or network."""
import importlib.util
import json
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from serverharbor import APP_ID

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_check", ROOT / "scripts/check-release.py")
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

class ReleaseReadiness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        shutil.copytree(ROOT / "data", self.root / "data")
        (self.root / "serverharbor").mkdir()
        self.config = self.root / "serverharbor/billing_config.json"
        # Always use non-real, syntactically valid identifiers; no requests.
        self.data = {
            "provider": "polar", "mode": "live", "allow_preview": False,
            "organization_id": "00000000-0000-4000-8000-000000000001",
            "benefit_id": "00000000-0000-4000-8000-000000000002",
            "slug": "example-testing",
            "checkout_links": {p: f"https://buy.polar.sh/polar_cl_fake_{p}" for p in ("monthly", "annual", "lifetime")},
        }
        self.save()
        (self.root / "PRIVACY.md").write_text("Test fixture only")
        self.meta = self.root / "data" / (APP_ID + ".metainfo.xml")
        # Keep this fixture independent of the owner's evolving metadata and
        # the actual app version. Never copy their real license or screenshots.
        self.version = "1.0.0-rc2"
        tree = ET.parse(self.meta)
        component = tree.getroot()
        for screenshots in component.findall("screenshots"):
            component.remove(screenshots)
        component.find("project_license").text = "LicenseRef-proprietary"
        release = component.find("releases/release")
        release.set("version", self.version)
        release.set("type", "development")
        tree.write(self.meta)

    def save(self):
        self.config.write_text(json.dumps(self.data))

    def errors(self, **kwargs):
        kwargs.setdefault("version", self.version)
        return rc.check(self.root, **kwargs)[0]

    def test_live_candidate(self):
        self.assertEqual(self.errors(), [])

    def test_mismatched_mode(self):
        self.assertTrue(any("requested mode" in e for e in self.errors(mode="sandbox")))

    def test_sandbox_candidate(self):
        self.data["mode"] = "sandbox"
        self.data["checkout_links"] = {
            p: f"https://sandbox-api.polar.sh/v1/checkout-links/polar_cl_fake_{p}/redirect"
            for p in ("monthly", "annual", "lifetime")}
        self.save()
        self.assertEqual(self.errors(mode="sandbox"), [])
        self.assertTrue(any("live Polar" in e for e in self.errors(mode="sandbox", stage="publication")))

    def test_preview_enabled_raw_config(self):
        self.data["allow_preview"] = True
        self.save()
        self.assertTrue(any("preview" in e for e in self.errors()))

    def test_disabled_billing(self):
        self.data = {"provider":"polar", "mode":"disabled", "allow_preview":False}
        self.save()
        self.assertTrue(any("requested mode" in e for e in self.errors()))

    def test_invalid_or_secret_like_configuration_is_not_printed(self):
        self.data["api_token"] = "fake-private-token-value"
        self.save()
        e = self.errors()
        self.assertTrue(any("Invalid or missing" in x for x in e))
        self.assertNotIn("fake-private-token-value", str(e))

    def test_candidate_is_not_public_ready(self):
        e = self.errors(stage="publication")
        for term in ("stable release", "screenshots", "license"):
            self.assertTrue(any(term in x for x in e), e)

    def complete_publication_fixture(self):
        tree = ET.parse(self.meta)
        component = tree.getroot()
        self.version = "1.0.0"
        release = component.find("releases/release")
        release.set("version", self.version)
        release.set("type", "stable")
        component.find("project_license").text = "LicenseRef-proprietary=https://github.com/fixture/repo/blob/123abc/LICENSE"
        shots = ET.SubElement(component, "screenshots")
        for i in range(3):
            row = ET.SubElement(shots, "screenshot", {"type": "default"} if i == 0 else {})
            ET.SubElement(row, "image").text = f"https://raw.githubusercontent.com/fixture/repo/123abc/{i}.png"
            ET.SubElement(row, "caption").text = "Fixture only"
        tree.write(self.meta)
        (self.root / "LICENSE").write_text("Synthetic test license only; not a legal grant.")
    def test_completed_stable_fixture_passes_structural_checks_only(self):
        self.complete_publication_fixture()
        self.assertEqual(self.errors(stage="publication"), [])
    def test_proprietary_license_requires_https_link(self):
        self.complete_publication_fixture()
        tree = ET.parse(self.meta)
        tree.find("project_license").text = "LicenseRef-proprietary"
        tree.write(self.meta)
        self.assertTrue(any("HTTPS link" in x for x in self.errors(stage="publication")))
    def test_draft_license_is_not_ready(self):
        self.complete_publication_fixture()
        (self.root / "LICENSE").write_text("REVIEW DRAFT — NOT ADOPTED")
        self.assertTrue(any("review draft" in x for x in self.errors(stage="publication")))
    def test_legacy_identity_blocked(self):
        from serverharbor import LEGACY_APP_ID
        self.assertTrue(any("Private test app ID" in x for x in self.errors(stage="publication",app_id=LEGACY_APP_ID)))

    def test_version_mismatch(self):
        self.assertTrue(any("version" in x for x in self.errors(version="99.0.0")))

    def test_prerelease_cannot_claim_stable(self):
        tree = ET.parse(self.meta)
        tree.find("releases/release").set("type", "stable")
        tree.write(self.meta)
        self.assertTrue(any("Prerelease" in x for x in self.errors()))

    def test_prices_and_free_limit_required(self):
        self.meta.write_text(self.meta.read_text().replace("$5.99", "$1.99"))
        self.assertTrue(any("Pro prices" in x for x in self.errors()))

    def test_unsafe_or_placeholder_url(self):
        for url in ("https://example.com", "https://test.invalid/image.png", "http://somewhere.org", "https://user:pass@somewhere.org", "file:///x", ""):
            self.assertFalse(rc.https_url(url), url)
        self.assertTrue(rc.https_url("https://github.com/test-owner/test-project"))

    def test_missing_desktop_file(self):
        (self.root / "data" / (APP_ID + ".desktop")).unlink()
        self.assertTrue(any("launcher" in e for e in self.errors()))

    def test_absent_privacy_document(self):
        (self.root / "PRIVACY.md").unlink()
        self.assertTrue(any("Privacy" in e for e in self.errors()))
