"""Mocked remote package-manager and local platform boundaries."""
import unittest
from serverharbor.core import HarborError
from serverharbor.management import (
    PACKAGE_MANAGER_PROBE, PACKAGE_SCANS, detect_package_manager,
    parse_cached_package_updates, scan_cached_package_updates, require_apt_manager,
)
from serverharbor.platform_support import allows_runtime

class PlatformTests(unittest.TestCase):
    def test_linux_live_mode(self):
        self.assertTrue(allows_runtime("linux"))
    def test_windows_offline_only(self):
        for target in ("win32", "cygwin", "msys", "darwin", "freebsd"):
            self.assertFalse(allows_runtime(target))
            self.assertTrue(allows_runtime(target,smoke=True))

class PackageTests(unittest.TestCase):
    def test_native_detection_and_scan_use_no_elevation(self):
        for manager,response in [
            ("apt", "Listing...\ncurl/stable 2 amd64 [upgradable from: 1]\n"),
            ("pacman","curl 1-1 -> 2-1\n"),
            ("dnf","curl|x86_64|2-1.fc42\n"),
            ("dnf5","curl|x86_64|2-1.fc43\n")]:
            with self.subTest(manager=manager):
                calls=[]
                def runner(command,data,timeout,elevated):
                    calls.append(command)
                    self.assertIsNone(data);self.assertFalse(elevated)
                    return (0,manager+"\n","") if command==PACKAGE_MANAGER_PROBE else (0,response,"")
                kind,rows=scan_cached_package_updates(runner)
                self.assertEqual(kind,manager)
                self.assertEqual(rows[0][0],"curl")
                self.assertEqual(calls,[PACKAGE_MANAGER_PROBE,PACKAGE_SCANS[manager]])
    def test_unknown_or_ambiguous_does_not_scan(self):
        for bad in ("", "apt\npacman\n", "zypper", "apt\nunexpected"):
            calls=[]
            def runner(command,*args):
                calls.append(command)
                return 0,bad,""
            with self.assertRaises(HarborError): scan_cached_package_updates(runner)
            self.assertEqual(calls,[PACKAGE_MANAGER_PROBE])
    def test_probe_failure(self):
        with self.assertRaises(HarborError): detect_package_manager(lambda *_:(127,"","not found"))
    def test_non_apt_guard(self):
        for manager in ("pacman","dnf","dnf5"):
            with self.assertRaises(HarborError): require_apt_manager(lambda *_:(0,manager,""))
        require_apt_manager(lambda *_:(0,"apt",""))
    def test_pacman_no_matches(self):
        self.assertEqual(parse_cached_package_updates("pacman",(1,"","")),[])
    def test_pacman_missing_cache(self):
        with self.assertRaises(HarborError): parse_cached_package_updates("pacman",(1,"","database missing"))
    def test_dnf_empty_and_missing_cache(self):
        for manager in ("dnf","dnf5"):
            self.assertEqual(parse_cached_package_updates(manager,(0,"","")),[])
            for result in ((1,"","cache missing"),(0,"","warning: repository incomplete"),(0,"unexpected","")):
                with self.assertRaises(HarborError): parse_cached_package_updates(manager,result)
    def test_parse_pacman(self):
        self.assertEqual(parse_cached_package_updates("pacman",(0,"foo+bar 1:3.0-1 -> 1:3.0-2\n","")),
                         [("foo+bar","1:3.0-2","","1:3.0-1")])
    def test_parse_dnf(self):
        self.assertEqual(parse_cached_package_updates("dnf",(0,"python3-libs|x86_64|2:3.13-4.fc43\n","")),
                         [("python3-libs","2:3.13-4.fc43","x86_64","unknown")])
    def test_invalid_pacman_result(self):
        with self.assertRaises(HarborError): parse_cached_package_updates("pacman",(0,"not expected",""))
