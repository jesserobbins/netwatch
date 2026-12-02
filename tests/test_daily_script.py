import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "netwatch-daily.sh"

REPORT = [{
    "target": {"name": "laptop", "kind": "brew", "host": "local", "path": None},
    "report": {"findings": [{"package": "openssl@3", "state": "affected", "advisory": "OSV-1"},
                            {"package": "jpeg-xl", "state": "unknown", "advisory": "OSV-2"}],
               "updates": [{"package": "ffmpeg", "candidate": "9.2"}],
               "advisory_check_ok": True},
    "pending_updates": [],
}]


def fake_bin(directory, payload, code=0):
    path = Path(directory) / "netwatch"
    path.write_text("#!/bin/sh\ncat <<'JSON'\n%s\nJSON\nexit %d\n" % (json.dumps(payload), code))
    path.chmod(0o755)
    return path


class DigestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.digest = self.tmp / "digest"

    def run_script(self, binary, **env):
        return subprocess.run([str(SCRIPT)], capture_output=True, text=True,
                              env={**os.environ, "NETWATCH_BIN": str(binary),
                                   "NETWATCH_DIGEST_DIR": str(self.digest), **env})

    def test_the_script_parses_and_is_executable(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        result = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_it_prints_a_line_per_target_with_counts(self):
        result = self.run_script(fake_bin(self.tmp, REPORT))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("netwatch digest: complete", result.stdout)
        self.assertIn("laptop: 1 affected, 1 to review, 1 updates", result.stdout)
        self.assertIn("plan: netwatch preview laptop", result.stdout)

    def test_it_keeps_the_json_and_links_the_latest(self):
        self.run_script(fake_bin(self.tmp, REPORT))
        reports = [path for path in self.digest.glob("*.json") if not path.is_symlink()]
        self.assertEqual(len(reports), 1)
        self.assertTrue((self.digest / "latest.json").exists())
        self.assertEqual(json.loads(reports[0].read_text()), REPORT)

    def test_it_passes_the_check_status_through(self):
        result = self.run_script(fake_bin(self.tmp, REPORT, code=1))
        self.assertEqual(result.returncode, 1)
        self.assertIn("netwatch digest: incomplete", result.stdout)

    def test_an_incomplete_advisory_check_is_named_in_the_digest(self):
        payload = json.loads(json.dumps(REPORT))
        payload[0]["report"]["advisory_check_ok"] = False
        result = self.run_script(fake_bin(self.tmp, payload))
        self.assertIn("advisory check incomplete", result.stdout)

    def test_a_broken_report_does_not_lose_the_file_path(self):
        binary = Path(self.tmp) / "netwatch"
        binary.write_text("#!/bin/sh\necho 'not json'\n")
        binary.chmod(0o755)
        result = self.run_script(binary)
        self.assertIn("digest: unreadable report", result.stdout)
        self.assertIn(str(self.digest), result.stdout)


if __name__ == "__main__":
    unittest.main()
