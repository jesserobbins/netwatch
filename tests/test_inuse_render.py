import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from netwatch import adapters, cli, workflow
from netwatch.store import Store

DARWIN = ["Darwin\n", "arm64\n", "15.3.1\n", "501\n"]
PS = ("  PID STARTED                      COMM\n"
      "  501 Mon Dec  1 08:12:03 2026     /opt/homebrew/Cellar/openssl@3/3.5.0/bin/openssl\n")
LAUNCHCTL = "PID\tStatus\tLabel\n501\t0\tcom.example.svc\n"
SCAN = json.dumps({"findings": [{"formula": "openssl@3", "version": "3.5.0", "tag": "v3.5.0",
                                 "repo_url": "https://github.com/example/openssl",
                                 "vulnerabilities": [{"id": "OSV-1", "severity": "HIGH", "summary": "s",
                                                      "aliases": [], "fixed_versions": ["3.5.2"]}]}],
                   "skipped_formulae": [], "checked": 1, "complete": True,
                   "outdated_without_sbom": [], "unscanned_formulae": {}})
INFO = json.dumps({"formulae": [{"name": "openssl@3", "full_name": "openssl@3",
                                 "installed": [{"version": "3.5.0"}]}]})


def run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = exc.code or 0
    return code, out.getvalue()


def runner(ps=PS, launchctl=LAUNCHCTL):
    def call(t, argv, **kwargs):
        flat = " ".join(argv)
        if argv[0] == "ps":
            return ps
        if argv[0] == "launchctl":
            return launchctl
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
    return call


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "state.db")
        self.store = Store(Path(self.path))
        self.addCleanup(self.store.close)
        self.t = adapters.target("laptop", "brew")
        self.store.add_target("brew", self.t)

    def check(self, **kwargs):
        return workflow.check(self.store, self.t, runner=runner(**kwargs),
                              request=lambda url, body=None: {"results": []}, in_use=True)

    def test_the_text_report_shows_the_job_and_the_restart(self):
        self.check()
        code, text = run(["--db", self.path, "status", "laptop"])
        self.assertEqual(code, 0)
        self.assertIn("in use: job com.example.svc", text)
        self.assertIn("after upgrade: restart com.example.svc", text)

    def test_the_text_report_states_what_was_observed(self):
        self.check()
        code, text = run(["--db", self.path, "status", "laptop"])
        self.assertIn("observed 20", text)

    def test_json_keeps_the_data_and_the_clause_out(self):
        self.check()
        code, text = run(["--db", self.path, "--json", "status", "laptop"])
        payload = json.loads(text)
        self.assertIn("in_use", payload[0]["report"])
        self.assertNotIn("not evidence that nothing is running", text)

    def test_an_unavailable_observation_says_so_in_text(self):
        def failing(t, argv, **kwargs):
            if argv[0] in ("ps", "launchctl"):
                from netwatch.core import Error
                raise Error("not found")
            return runner()(t, argv, **kwargs)
        workflow.check(self.store, self.t, runner=failing,
                       request=lambda url, body=None: {"results": []}, in_use=True)
        code, text = run(["--db", self.path, "status", "laptop"])
        self.assertIn("in use: unavailable", text)
        self.assertIn("not evidence that nothing is running", text)

    def test_the_check_parser_accepts_the_flag(self):
        code, text = run(["check", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("--in-use", text)


if __name__ == "__main__":
    unittest.main()
