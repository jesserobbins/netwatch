import unittest

from netwatch import adapters
from netwatch.core import Error


def runner_for(outputs):
    """Return a runner that answers by the first argv element and records calls."""
    calls = []

    def run(t, argv, *, ok=(0,), timeout=120):
        calls.append(argv)
        key = argv[0]
        if key not in outputs:
            raise Error("command unavailable: " + key)
        value = outputs[key]
        if isinstance(value, Exception):
            raise value
        return value

    run.calls = calls
    return run


PS = """  PID STARTED                      COMM
  501 Mon Dec  1 08:12:03 2026     /opt/homebrew/Cellar/openssl@3/3.5.0/bin/openssl
  502 Mon Dec  1 09:00:00 2026     /Users/example/.local/share/uv/tools/ruff/bin/python
  503 Mon Dec  1 09:01:00 2026     /Applications/Some App.app/Contents/MacOS/Some App
  504 Mon Dec  1 09:02:00 2026     (launchd)
"""

LAUNCHCTL = """PID\tStatus\tLabel
501\t0\tcom.example.svc
-\t0\tcom.example.idle
"""


class ProcessRowTests(unittest.TestCase):
    def test_it_reads_pid_start_time_and_full_path(self):
        rows = adapters.process_rows({"host": "local", "kind": "brew"}, runner_for({"ps": PS}))
        self.assertEqual(rows[0], {"pid": 501, "started": "Mon Dec  1 08:12:03 2026",
                                   "exe": "/opt/homebrew/Cellar/openssl@3/3.5.0/bin/openssl"})

    def test_it_keeps_a_path_that_contains_spaces(self):
        rows = adapters.process_rows({"host": "local", "kind": "brew"}, runner_for({"ps": PS}))
        self.assertEqual(rows[2]["exe"], "/Applications/Some App.app/Contents/MacOS/Some App")

    def test_it_keeps_a_parenthesised_comm(self):
        rows = adapters.process_rows({"host": "local", "kind": "brew"}, runner_for({"ps": PS}))
        self.assertEqual(rows[3]["exe"], "(launchd)")

    def test_it_skips_the_header_and_blank_lines(self):
        rows = adapters.process_rows({"host": "local", "kind": "brew"}, runner_for({"ps": PS}))
        self.assertEqual([row["pid"] for row in rows], [501, 502, 503, 504])

    def test_a_row_it_cannot_parse_is_skipped_rather_than_invented(self):
        broken = PS + "notapid Mon Dec  1 09:03:00 2026 /usr/bin/thing\n"
        rows = adapters.process_rows({"host": "local", "kind": "brew"}, runner_for({"ps": broken}))
        self.assertEqual(len(rows), 4)

    def test_it_asks_for_the_column_set_it_parses(self):
        run = runner_for({"ps": PS})
        adapters.process_rows({"host": "local", "kind": "brew"}, run)
        self.assertEqual(run.calls, [["ps", "-Ao", "pid,lstart,comm"]])


class LaunchdRowTests(unittest.TestCase):
    def test_it_reads_a_loaded_job_with_its_pid(self):
        rows = adapters.launchd_rows({"host": "local", "kind": "brew"}, runner_for({"launchctl": LAUNCHCTL}))
        self.assertEqual(rows[0], {"pid": 501, "status": "0", "label": "com.example.svc"})

    def test_a_loaded_job_with_no_pid_keeps_none(self):
        rows = adapters.launchd_rows({"host": "local", "kind": "brew"}, runner_for({"launchctl": LAUNCHCTL}))
        self.assertIsNone(rows[1]["pid"])
        self.assertEqual(rows[1]["label"], "com.example.idle")

    def test_it_skips_the_header(self):
        rows = adapters.launchd_rows({"host": "local", "kind": "brew"}, runner_for({"launchctl": LAUNCHCTL}))
        self.assertEqual(len(rows), 2)

    def test_a_missing_launchctl_is_an_error_for_the_caller_to_cover(self):
        with self.assertRaises(Error):
            adapters.launchd_rows({"host": "local", "kind": "ubuntu"}, runner_for({}))


if __name__ == "__main__":
    unittest.main()
