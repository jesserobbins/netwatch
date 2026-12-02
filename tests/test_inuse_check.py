import json
import tempfile
import unittest
from pathlib import Path

from netwatch import adapters, inuse, store as store_module, workflow
from netwatch.core import Error
from netwatch.store import Store

DARWIN = ["Darwin\n", "arm64\n", "15.3.1\n", "501\n"]
PS = "  PID STARTED                      COMM\n  501 Mon Dec  1 08:12:03 2026     /opt/homebrew/Cellar/openssl@3/3.5.0/bin/openssl\n"
LAUNCHCTL = "PID\tStatus\tLabel\n501\t0\tcom.example.svc\n"
SCAN = json.dumps({"findings": [{"formula": "openssl@3", "version": "3.5.0", "tag": "v3.5.0",
                                 "repo_url": "https://github.com/example/openssl",
                                 "vulnerabilities": [{"id": "OSV-1", "severity": "HIGH", "summary": "s",
                                                      "aliases": [], "fixed_versions": ["3.5.2"]}]}],
                   "skipped_formulae": [], "checked": 1, "complete": True,
                   "outdated_without_sbom": [], "unscanned_formulae": {}})
INFO = json.dumps({"formulae": [{"name": "openssl@3", "full_name": "openssl@3",
                                 "installed": [{"version": "3.5.0"}]}]})


class InUseCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "state.db")
        self.addCleanup(self.store.close)
        self.t = adapters.target("laptop", "brew")
        self.store.add_target(self.t["kind"], self.t)
        self.ps, self.launchctl, self.calls = PS, LAUNCHCTL, []

    def runner(self, t, argv, **kwargs):
        flat = " ".join(argv)
        self.calls.append(argv[0])
        if argv[0] == "ps":
            return self.ps
        if argv[0] == "launchctl":
            return self.launchctl
        if argv[0] == "uname":
            return "Darwin\n" if "-s" in argv else "arm64\n"
        if argv[0] == "sw_vers":
            return "15.3.1\n"
        if argv[0] == "id":
            return "501\n"
        if "commands" in flat:
            return "vulns\n"
        if "vulns" in flat:
            return SCAN
        if "outdated" in flat:
            return json.dumps({"formulae": [], "casks": []})
        if "--installed" in flat:
            return INFO
        if "--cask" in flat and "--versions" in flat:
            return ""
        if "list" in flat and "--versions" in flat:
            return "openssl@3 3.5.0\n"
        return ""

    def check(self, **kwargs):
        return workflow.check(self.store, self.t, runner=self.runner,
                              request=lambda url, body=None: {"results": []}, **kwargs)

    def test_off_by_default_and_no_reads_paid_for(self):
        report = self.check()
        self.assertNotIn("in_use", report)
        self.assertNotIn("ps", self.calls)
        self.assertNotIn("launchctl", self.calls)

    def test_the_flag_puts_the_observation_in_the_report(self):
        report = self.check(in_use=True)
        self.assertEqual(report["in_use"]["state"], "observed")
        item = report["in_use"]["items"][0]
        self.assertEqual(item["identity"], "openssl@3")
        self.assertEqual(item["detail"]["label"], "com.example.svc")

    def test_a_failed_read_does_not_change_the_advisory_verdict(self):
        self.ps = ""
        self.launchctl = ""
        report = self.check(in_use=True)
        self.assertEqual(report["in_use"]["state"], "observed")
        self.assertTrue(report["advisory_check_ok"])

    def test_a_changed_observation_set_writes_one_event(self):
        self.check(in_use=True)
        first = [e for e in self.store.events() if e["kind"] == "in_use_changed"]
        self.assertEqual(len(first), 1)
        self.check(in_use=True)
        again = [e for e in self.store.events() if e["kind"] == "in_use_changed"]
        self.assertEqual(len(again), 1, "an unchanged observation must not write another event")


if __name__ == "__main__":
    unittest.main()
